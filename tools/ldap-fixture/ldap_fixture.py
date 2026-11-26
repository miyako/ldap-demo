#!/usr/bin/env python3
"""A tiny in-memory LDAP v3 server for the ldap-demo (stdlib only).

Serves the demo directory over TLS so the miyako/ldap component can be
exercised without a real directory server:

    ldaps://localhost:1636        (TLS from the first byte)
    ldap://localhost:1389         (StartTLS upgrade)

Supported operations: simple bind, StartTLS, search (base/one/sub with
& | ! = presence substrings >= <=), add, modify, delete, modify-DN
(rename only), compare, the Who Am I? and password-modify extended
operations, unbind and abandon. RootDSE included.

Refusals are deliberate demo material: writes while anonymous, the
password-modify extended operation while bound with a simple bind, and
a size limit that truncates a large search.

    $ python3 tools/ldap-fixture/ldap_fixture.py            # ldaps + starttls
    $ python3 tools/ldap-fixture/ldap_fixture.py --status out.json
    $ python3 tools/ldap-fixture/ldap_fixture.py --stop     # stop a run

Status JSON (written when --status is given) tells the demo where to
connect: uri, base, bindDN, password, caCert, entries.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

RUN_DIR = Path(__file__).resolve().parent / "run"

# LDAP protocol constants
LDAP_PORT_PLAIN = 1389
LDAP_PORT_TLS = 1636
BASE_DN = "DC=demo,DC=example"
BIND_DN = "CN=Demo Admin,OU=People,DC=demo,DC=example"
BIND_PASSWORD = "demo-secret"

# result codes
SUCCESS = 0
OPERATIONS_ERROR = 1
PROTOCOL_ERROR = 2
TIME_LIMIT_EXCEEDED = 3
SIZE_LIMIT_EXCEEDED = 4
AUTH_METHOD_NOT_SUPPORTED = 7
STRONGER_AUTH_REQUIRED = 8
NO_SUCH_ATTRIBUTE = 16
UNDEFINED_ATTRIBUTE_TYPE = 17
INAPPROPRIATE_MATCHING = 18
ATTRIBUTE_OR_VALUE_EXISTS = 20
NO_SUCH_OBJECT = 32
NOT_ALLOWED_ON_NONLEAF = 66
ENTRY_ALREADY_EXISTS = 68
INVALID_CREDENTIALS = 49
INSUFFICIENT_ACCESS_RIGHTS = 50
UNWILLING_TO_PERFORM = 53
OTHER = 80

RESULT_NAMES = {
    SUCCESS: "success", OPERATIONS_ERROR: "operationsError",
    PROTOCOL_ERROR: "protocolError", TIME_LIMIT_EXCEEDED: "timeLimitExceeded",
    SIZE_LIMIT_EXCEEDED: "sizeLimitExceeded",
    AUTH_METHOD_NOT_SUPPORTED: "authMethodNotSupported",
    STRONGER_AUTH_REQUIRED: "strongerAuthRequired",
    NO_SUCH_ATTRIBUTE: "noSuchAttribute",
    UNDEFINED_ATTRIBUTE_TYPE: "undefinedAttributeType",
    INAPPROPRIATE_MATCHING: "inappropriateMatching",
    ATTRIBUTE_OR_VALUE_EXISTS: "attributeOrValueExists",
    NO_SUCH_OBJECT: "noSuchObject", NOT_ALLOWED_ON_NONLEAF: "notAllowedOnNonLeaf",
    ENTRY_ALREADY_EXISTS: "entryAlreadyExists",
    INVALID_CREDENTIALS: "invalidCredentials",
    INSUFFICIENT_ACCESS_RIGHTS: "insufficientAccessRights",
    UNWILLING_TO_PERFORM: "unwillingToPerform", OTHER: "other",
}

TAG_BIND_REQUEST = 0x60
TAG_BIND_RESPONSE = 0x61
TAG_UNBIND_REQUEST = 0x42
TAG_SEARCH_REQUEST = 0x63
TAG_SEARCH_RESULT_ENTRY = 0x64
TAG_SEARCH_RESULT_DONE = 0x65
TAG_MODIFY_REQUEST = 0x66
TAG_MODIFY_RESPONSE = 0x67
TAG_ADD_REQUEST = 0x68
TAG_ADD_RESPONSE = 0x69
TAG_DEL_REQUEST = 0x4A
TAG_DEL_RESPONSE = 0x6B
TAG_MODDN_REQUEST = 0x6C
TAG_MODDN_RESPONSE = 0x6D
TAG_COMPARE_REQUEST = 0x6E
TAG_COMPARE_RESPONSE = 0x6F
TAG_ABANDON_REQUEST = 0x50
TAG_EXTENDED_REQUEST = 0x77
TAG_EXTENDED_RESPONSE = 0x78

OID_STARTTLS = "1.3.6.1.4.1.1466.20037"
OID_WHOAMI = "1.3.6.1.4.1.4203.1.11.3"
OID_PASSWORD_MODIFY = "1.3.6.1.4.1.4203.1.11.1"


# ---------------------------------------------------------------- BER ----
def ber_tlv(tag: int, payload: bytes) -> bytes:
    length = len(payload)
    if length < 0x80:
        header = struct.pack("B", tag) + bytes([length])
    else:
        size = length.to_bytes((length.bit_length() + 7) // 8, "big")
        header = struct.pack("B", tag) + bytes([0x80 | len(size)]) + size
    return header + payload


def _int_bytes(value: int) -> bytes:
    if value == 0:
        return b"\x00"
    length = (value.bit_length() + 8) // 8
    return value.to_bytes(length, "big", signed=True)


def ber_integer(value: int) -> bytes:
    return ber_tlv(0x02, _int_bytes(value))


def ber_enumerated(value: int) -> bytes:
    return ber_tlv(0x0A, _int_bytes(value))


def ber_octets(value: bytes | str) -> bytes:
    if isinstance(value, str):
        value = value.encode("utf-8")
    return ber_tlv(0x04, value)


def ber_boolean(value: bool) -> bytes:
    return ber_tlv(0x01, b"\xff" if value else b"\x00")


def ber_sequence(*parts: bytes) -> bytes:
    return ber_tlv(0x30, b"".join(parts))


def ber_set(*parts: bytes) -> bytes:
    return ber_tlv(0x31, b"".join(parts))


def ber_context(tag: int, payload: bytes) -> bytes:
    return ber_tlv(0x80 | tag, payload)


def ber_read(data: bytes, offset: int) -> tuple[int, bytes, int]:
    """Return (tag, content, next_offset) for one TLV."""
    if offset >= len(data):
        raise ValueError("truncated BER")
    tag = data[offset]
    offset += 1
    first = data[offset]
    offset += 1
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or offset + count > len(data):
            raise ValueError("bad BER length")
        length = int.from_bytes(data[offset:offset + count], "big")
        offset += count
    content = data[offset:offset + length]
    if len(content) < length:
        raise ValueError("truncated BER content")
    return tag, content, offset + length


def ber_children(content: bytes) -> list[tuple[int, bytes]]:
    """Return [(tag, content), ...] for a constructed value."""
    parts: list[tuple[int, bytes]] = []
    offset = 0
    while offset < len(content):
        tag, child, offset = ber_read(content, offset)
        parts.append((tag, child))
    return parts


def ber_get(children: list[tuple[int, bytes]], tag: int) -> bytes:
    for child_tag, child in children:
        if child_tag == tag:
            return child
    raise ValueError(f"missing BER tag {tag:#x}")


def ber_int_value(content: bytes) -> int:
    return int.from_bytes(content, "big", signed=True) if content else 0


def ber_text(content: bytes) -> str:
    return content.decode("utf-8", "replace")


# ------------------------------------------------------------ directory ----
def _person(cn: str, sn: str, given: str, uid: str, mail: str,
            phone: str, dept: str, kind: str) -> dict:
    dn = f"CN={cn},OU=People,{BASE_DN}"
    return {
        "dn": dn,
        "attrs": {
            "objectClass": ["top", "person", "organizationalPerson", "inetOrgPerson"],
            "cn": [cn], "sn": [sn], "givenName": [given], "uid": [uid],
            "mail": [mail], "telephoneNumber": [phone],
            "departmentNumber": [dept], "employeeType": [kind],
        },
    }


def demo_entries() -> dict:
    """The demo directory: an OU tree with people, groups and a machine."""
    people = [
        _person("Alice Anderson", "Anderson", "Alice", "aalice",
                "alice@demo.example", "+81-3-1111-0001", "engineering", "staff"),
        _person("Bob Brown", "Brown", "Bob", "bbob",
                "bob@demo.example", "+81-3-1111-0002", "engineering", "staff"),
        _person("Carol Chen", "Chen", "Carol", "ccarol",
                "carol@demo.example", "+81-3-1111-0003", "design", "staff"),
        _person("Dave Dupont", "Dupont", "Dave", "ddave",
                "dave@demo.example", "+81-3-1111-0004", "sales", "contract"),
        # a name with a comma, to make DN escaping visible
        _person("Eve Example, Jr.", "Example", "Eve", "eeve",
                "eve@demo.example", "+81-3-1111-0005", "sales", "staff"),
        # a Japanese name, to show UTF-8 round trips
        _person("山田 太郎", "山田", "太郎", "tyamada",
                "taro@demo.example", "+81-3-1111-0006", "engineering", "staff"),
        _person("Fred Field", "Field", "Fred", "ffred",
                "fred@demo.example", "+81-3-1111-0007", "support", "guest"),
        _person("Grace Gray", "Gray", "Grace", "ggrace",
                "grace@demo.example", "+81-3-1111-0008", "support", "guest"),
    ]
    entries = {person["dn"].lower(): person for person in people}

    ou = lambda name, description: {  # noqa: E731
        "dn": f"OU={name},{BASE_DN}",
        "attrs": {"objectClass": ["top", "organizationalUnit"],
                  "ou": [name], "description": [description]},
    }
    for unit in (ou("People", "Demo people"), ou("Groups", "Demo groups"),
                 ou("Scratch", "Writable playground for the demo")):
        entries[unit["dn"].lower()] = unit

    group = lambda name, members: {  # noqa: E731
        "dn": f"CN={name},OU=Groups,{BASE_DN}",
        "attrs": {"objectClass": ["top", "groupOfNames"],
                  "cn": [name],
                  "member": [f"CN={m},OU=People,{BASE_DN}" for m in members]},
    }
    for entry in (group("Engineers", ["Alice Anderson", "Bob Brown", "山田 太郎"]),
                  group("Support", ["Grace Gray", "Fred Field"])):
        entries[entry["dn"].lower()] = entry

    entries[BIND_DN.lower()] = {
        "dn": BIND_DN,
        "attrs": {"objectClass": ["top", "person", "organizationalPerson"],
                  "cn": ["Demo Admin"], "sn": ["Admin"],
                  "description": ["fixture bind account"]},
    }
    return entries


class Directory:
    """In-memory tree with case-insensitive DN lookup."""

    def __init__(self) -> None:
        self.entries = demo_entries()
        self.lock = threading.Lock()

    def get(self, dn: str) -> dict | None:
        return self.entries.get(dn.strip().lower())

    def children_of(self, dn: str) -> list[dict]:
        suffix = "," + dn.strip().lower()
        return [entry for key, entry in self.entries.items()
                if key.endswith(suffix)]

    def is_ancestor(self, dn: str) -> bool:
        return bool(self.children_of(dn))

    def add(self, dn: str, attrs: dict) -> None:
        key = dn.strip().lower()
        if key in self.entries:
            raise LdapError(ENTRY_ALREADY_EXISTS, dn)
        if "/" in dn or not dn:
            raise LdapError(OTHER, dn, "unacceptable DN")
        self.entries[key] = {"dn": dn, "attrs": attrs}

    def delete(self, dn: str) -> None:
        key = dn.strip().lower()
        entry = self.entries.get(key)
        if entry is None:
            raise LdapError(NO_SUCH_OBJECT, dn)
        if self.is_ancestor(dn):
            raise LdapError(NOT_ALLOWED_ON_NONLEAF, dn)
        del self.entries[key]

    def rename(self, dn: str, new_rdn: str, delete_old: bool) -> str:
        entry = self.get(dn)
        if entry is None:
            raise LdapError(NO_SUCH_OBJECT, dn)
        parent = dn.split(",", 1)[1] if "," in dn else ""
        new_dn = f"{new_rdn},{parent}" if parent else new_rdn
        if self.get(new_dn) is not None and new_dn.lower() != dn.strip().lower():
            raise LdapError(ENTRY_ALREADY_EXISTS, new_dn)
        with self.lock:
            del self.entries[dn.strip().lower()]
            if delete_old:
                old_cn = entry["attrs"].get("cn")
                rdn_attr, _, rdn_value = new_rdn.partition("=")
                if old_cn and rdn_attr.lower() == "cn":
                    entry["attrs"]["cn"] = [rdn_value]
            entry["dn"] = new_dn
            self.entries[new_dn.lower()] = entry
        return new_dn

    def modify(self, dn: str, changes: list[tuple[str, str, list[bytes]]]) -> None:
        entry = self.get(dn)
        if entry is None:
            raise LdapError(NO_SUCH_OBJECT, dn)
        with self.lock:
            for operation, attr, values in changes:
                name = attr.lower()
                if name not in ("objectclass", "cn", "sn", "givenname", "uid",
                                "mail", "telephonenumber", "departmentnumber",
                                "employeetype", "description", "member", "ou"):
                    raise LdapError(UNDEFINED_ATTRIBUTE_TYPE, attr)
                current = entry["attrs"].setdefault(attr, [])
                if operation == "add":
                    for value in values:
                        if value in current:
                            raise LdapError(ATTRIBUTE_OR_VALUE_EXISTS, attr)
                        current.append(value)
                elif operation == "delete":
                    if not values:
                        entry["attrs"].pop(attr, None)
                        continue
                    for value in values:
                        if value not in current:
                            raise LdapError(NO_SUCH_ATTRIBUTE, attr)
                        current.remove(value)
                    if not current:
                        entry["attrs"].pop(attr, None)
                elif operation == "replace":
                    if values:
                        entry["attrs"][attr] = list(values)
                    else:
                        entry["attrs"].pop(attr, None)


class LdapError(Exception):
    def __init__(self, code: int, matched: str = "", message: str = "") -> None:
        super().__init__(message or RESULT_NAMES.get(code, str(code)))
        self.code = code
        self.matched = matched
        self.message = message


# ---------------------------------------------------------------- filter ----
class FilterNode:
    def __init__(self, kind: str, **parts) -> None:
        self.kind = kind
        self.parts = parts

    def matches(self, entry: dict) -> bool:
        attrs = entry["attrs"]
        if self.kind == "and":
            return all(child.matches(entry) for child in self.parts["children"])
        if self.kind == "or":
            return any(child.matches(entry) for child in self.parts["children"])
        if self.kind == "not":
            return not self.parts["child"].matches(entry)
        if self.kind == "present":
            name = self.parts["attr"].lower()
            return any(value for key, values in attrs.items()
                       if key.lower() == name for value in values)
        if self.kind in ("equal", "greater", "less"):
            name = self.parts["attr"].lower()
            want = self.parts["value"]
            for key, values in attrs.items():
                if key.lower() != name:
                    continue
                for value in values:
                    text = _value_text(value)
                    if self.kind == "equal" and text == want:
                        return True
                    if self.kind == "greater" and text > want:
                        return True
                    if self.kind == "less" and text < want:
                        return True
            return False
        if self.kind == "substring":
            name = self.parts["attr"].lower()
            pieces = self.parts["pieces"]
            for key, values in attrs.items():
                if key.lower() != name:
                    continue
                for value in values:
                    if _substring_match(_value_text(value), pieces):
                        return True
            return False
        return False


def _value_text(value: object) -> str:
    """Attribute values are str (built-in entries) or bytes (from the wire)."""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


def _substring_match(text: str, pieces: list[tuple[str, str]]) -> bool:
    position = 0
    for kind, part in pieces:
        if kind == "initial":
            if not text.startswith(part):
                return False
            position = len(part)
        elif kind == "any":
            found = text.find(part, position)
            if found < 0:
                return False
            position = found + len(part)
        elif kind == "final":
            return text.endswith(part)
    return True


# ------------------------------------------------------------- protocol ----
class Message:
    """One decoded LDAP message: message id plus protocol op."""

    def __init__(self, message_id: int, tag: int, content: bytes) -> None:
        self.id = message_id
        self.tag = tag
        self.content = content


def decode_message(payload: bytes) -> Message:
    """Decode one LDAPMessage given the outer SEQUENCE's content."""
    children = ber_children(payload)
    if len(children) < 2 or children[0][0] != 0x02:
        raise ValueError("not an LDAPMessage")
    message_id = ber_int_value(children[0][1])
    op_tag, op_content = children[1]
    return Message(message_id, op_tag, op_content)


def result_message(message_id: int, tag: int, code: int, matched: str,
                   message: str, extra: bytes = b"") -> bytes:
    body = (ber_enumerated(code) + ber_octets(matched) + ber_octets(message)
            + extra)
    return ber_tlv(0x30, ber_integer(message_id) + ber_tlv(tag, body))


def search_result_done(message_id: int, code: int, message: str) -> bytes:
    return result_message(message_id, TAG_SEARCH_RESULT_DONE, code, "", message)


def _root_dse() -> dict:
    return {
        "dn": "",
        "attrs": {
            "objectClass": ["top"],
            "namingContexts": [BASE_DN],
            "supportedLDAPVersion": ["3"],
            "supportedExtension": [OID_WHOAMI, OID_PASSWORD_MODIFY, OID_STARTTLS],
            "vendorName": ["ldap-demo fixture"],
            "subschemaSubentry": ["cn=Subschema"],
        },
    }


class Connection:
    """One client connection: bind state plus the message loop."""

    def __init__(self, server: "FixtureServer", sock: socket.socket) -> None:
        self.server = server
        self.sock = sock
        self.bound_dn: str | None = None  # None until a bind succeeded

    def start(self, is_tls: bool) -> None:
        def worker() -> None:
            if is_tls:
                try:
                    self.sock = self.server.tls_context.wrap_socket(
                        self.sock, server_side=True)
                except ssl.SSLError as error:
                    print(f"fixture: tls wrap failed: {error!r}",
                          file=sys.stderr, flush=True)
                    return
            self.run()

        threading.Thread(target=worker, daemon=True).start()

    # ---- helpers
    def require_bound(self) -> str:
        if self.bound_dn is None:
            raise LdapError(INSUFFICIENT_ACCESS_RIGHTS, "",
                            "bind before writing")
        return self.bound_dn

    # ---- message loop
    def run(self) -> None:
        try:
            while True:
                header = self._read_exact(2)
                if header is None:
                    return
                first = header[1]
                if first < 0x80:
                    length = first
                else:
                    count = first & 0x7F
                    rest = self._read_exact(count)
                    if rest is None:
                        return
                    length = int.from_bytes(rest, "big")
                body = self._read_exact(length)
                if body is None:
                    return
                message = decode_message(body)
                reply = self.dispatch(message)
                if reply is not None:
                    self.sock.sendall(reply)
        except Exception as error:  # noqa: BLE001 - one bad connection dies alone
            if not isinstance(error, (OSError, ValueError, ssl.SSLError)):
                print(f"fixture connection error: {error!r}", file=sys.stderr,
                      flush=True)

    def _read_exact(self, count: int) -> bytes | None:
        if count == 0:
            return b""
        chunks = []
        remaining = count
        while remaining:
            try:
                chunk = self.sock.recv(min(remaining, 65536))
            except (OSError, ssl.SSLError):
                return None
            if not chunk:
                return None
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    # ---- dispatch
    def dispatch(self, message: Message) -> bytes | None:
        if message.tag == TAG_UNBIND_REQUEST:
            return None
        if message.tag == TAG_ABANDON_REQUEST:
            return None
        try:
            if message.tag == TAG_BIND_REQUEST:
                return self.bind(message)
            if message.tag == TAG_SEARCH_REQUEST:
                return self.search(message)
            if message.tag == TAG_ADD_REQUEST:
                return self.add(message)
            if message.tag == TAG_MODIFY_REQUEST:
                return self.modify(message)
            if message.tag == TAG_DEL_REQUEST:
                return self.delete(message)
            if message.tag == TAG_MODDN_REQUEST:
                return self.modify_dn(message)
            if message.tag == TAG_COMPARE_REQUEST:
                return self.compare(message)
            if message.tag == TAG_EXTENDED_REQUEST:
                return self.extended(message)
            return result_message(message.id, TAG_EXTENDED_RESPONSE,
                                  PROTOCOL_ERROR, "", "unknown operation")
        except LdapError as error:
            tag = _response_tag(message.tag)
            return result_message(message.id, tag, error.code,
                                  error.matched, error.message)

    # ---- operations
    def bind(self, message: Message) -> bytes:
        parts = ber_children(message.content)
        version = ber_int_value(parts[0][1])
        name_tag, name_content = parts[1]
        if name_tag not in (0x04, 0x80):
            raise LdapError(AUTH_METHOD_NOT_SUPPORTED, "", "bind name")
        dn = ber_text(name_content)
        auth_tag, auth_content = parts[2]
        if auth_tag == 0x80:  # simple
            if version != 3:
                raise LdapError(PROTOCOL_ERROR, "", "LDAP version must be 3")
            password = auth_content.decode("utf-8", "replace")
            if not dn and not password:
                self.bound_dn = None  # anonymous
                return result_message(message.id, TAG_BIND_RESPONSE, SUCCESS,
                                      "", "")
            if dn.strip().lower() == BIND_DN.lower() and password == BIND_PASSWORD:
                self.bound_dn = BIND_DN
                return result_message(message.id, TAG_BIND_RESPONSE, SUCCESS,
                                      "", "")
            if dn.strip().lower() == BIND_DN.lower():
                raise LdapError(INVALID_CREDENTIALS, "", "wrong password")
            raise LdapError(INVALID_CREDENTIALS, "", "no such bind account")
        raise LdapError(AUTH_METHOD_NOT_SUPPORTED, "",
                        "only simple bind is supported by the fixture")

    def search(self, message: Message) -> bytes:
        parts = ber_children(message.content)
        base_dn = ber_text(parts[0][1])
        scope = ber_int_value(parts[1][1])
        size_limit = ber_int_value(parts[3][1])
        filter_node = parse_filter(*parts[6])
        wanted = [ber_text(item[1]) for item in ber_children(parts[7][1])]

        directory = self.server.directory
        if base_dn.strip() == "":
            if scope == 0:
                candidates = [_root_dse()]
            else:
                candidates = list(directory.entries.values())
        elif directory.get(base_dn) is None and not directory.is_ancestor(base_dn):
            raise LdapError(NO_SUCH_OBJECT, BASE_DN, "no such base")
        else:
            candidates = self._select(base_dn, scope)

        matched = [entry for entry in candidates
                   if filter_node is None or filter_node.matches(entry)]

        limit = size_limit if size_limit > 0 else self.server.size_limit
        truncated = len(matched) > limit
        reply = b""
        for entry in matched[:limit]:
            reply += self._entry_message(message.id, entry, wanted)
        code = SIZE_LIMIT_EXCEEDED if truncated else SUCCESS
        text = "size limit exceeded" if truncated else ""
        reply += search_result_done(message.id, code, text)
        return reply

    def _select(self, base_dn: str, scope: int) -> list[dict]:
        directory = self.server.directory
        if scope == 0:
            entry = directory.get(base_dn)
            return [entry] if entry else []
        if scope == 1:
            return directory.children_of(base_dn)
        # whole subtree: the base plus everything under it
        base = directory.get(base_dn)
        found = list(directory.children_of(base_dn))
        if base is not None:
            found.insert(0, base)
        return found

    def _entry_message(self, message_id: int, entry: dict,
                       wanted: list[str]) -> bytes:
        pairs = b""
        lower_wanted = [name.lower() for name in wanted]
        for name, values in entry["attrs"].items():
            if lower_wanted and name.lower() not in lower_wanted:
                continue
            values_part = b"".join(ber_octets(value) for value in values)
            pairs += ber_sequence(ber_octets(name), ber_set(values_part))
        attributes = ber_tlv(0x30, pairs)
        body = ber_octets(entry["dn"]) + attributes
        return ber_tlv(0x30, ber_integer(message_id)
                       + ber_tlv(TAG_SEARCH_RESULT_ENTRY, body))

    def add(self, message: Message) -> bytes:
        self.require_bound()
        parts = ber_children(message.content)
        dn = ber_text(parts[0][1])
        attribute_list = ber_get(parts, 0x30)
        attrs: dict[str, list[bytes]] = {}
        for _item_tag, item_content in ber_children(attribute_list):
            fields = ber_children(item_content)
            name = ber_text(ber_get(fields, 0x04))
            values = ber_get(fields, 0x31)
            attrs.setdefault(name, []).extend(
                child[1] for child in ber_children(values))
        self.server.directory.add(dn, attrs)
        return result_message(message.id, TAG_ADD_RESPONSE, SUCCESS, "", "")

    def modify(self, message: Message) -> bytes:
        self.require_bound()
        parts = ber_children(message.content)
        dn = ber_text(parts[0][1])
        change_list = parts[1][1]
        changes = []
        for _change_tag, change_content in ber_children(change_list):
            fields = ber_children(change_content)
            operation = ["add", "delete", "replace"][ber_int_value(fields[0][1])]
            item_fields = ber_children(fields[1][1])
            attr = ber_text(item_fields[0][1])
            values = [child[1] for child in ber_children(item_fields[1][1])] \
                if len(item_fields) > 1 else []
            changes.append((operation, attr, values))
        self.server.directory.modify(dn, changes)
        return result_message(message.id, TAG_MODIFY_RESPONSE, SUCCESS, "", "")

    def delete(self, message: Message) -> bytes:
        self.require_bound()
        self.server.directory.delete(ber_text(message.content))
        return result_message(message.id, TAG_DEL_RESPONSE, SUCCESS, "", "")

    def modify_dn(self, message: Message) -> bytes:
        self.require_bound()
        parts = ber_children(message.content)
        dn = ber_text(parts[0][1])
        new_rdn = ber_text(parts[1][1])
        delete_old = ber_boolean(parts[2][1]) if len(parts) > 2 else True
        if len(parts) > 3:  # newSuperior present: the fixture renames only
            raise LdapError(UNWILLING_TO_PERFORM, dn,
                            "the fixture renames in place only")
        self.server.directory.rename(dn, new_rdn, delete_old)
        return result_message(message.id, TAG_MODDN_RESPONSE, SUCCESS, "", "")

    def compare(self, message: Message) -> bytes:
        parts = ber_children(message.content)
        dn = ber_text(parts[0][1])
        fields = ber_children(parts[1][1])
        attr = ber_text(fields[0][1])
        value = fields[1][1]
        entry = self.server.directory.get(dn)
        if entry is None:
            raise LdapError(NO_SUCH_OBJECT, dn)
        current = entry["attrs"].get(attr, [])
        present = any(existing == value for existing in current)
        code = 6 if present else 5  # compareTrue / compareFalse
        return result_message(message.id, TAG_COMPARE_RESPONSE, code, "", "")

    def extended(self, message: Message) -> bytes:
        parts = ber_children(message.content)
        oid = ber_text(ber_get(parts, 0x80))
        if oid == OID_STARTTLS:
            if self.server.tls_context is None:
                raise LdapError(PROTOCOL_ERROR, "", "no TLS certificate")
            response = result_message(message.id, TAG_EXTENDED_RESPONSE,
                                      SUCCESS, "", "")
            self.sock.sendall(response)
            self.sock = self.server.tls_context.wrap_socket(
                self.sock, server_side=True)
            return None  # already sent; the loop continues over TLS
        if oid == OID_WHOAMI:
            self.require_bound()
            identity = self.bound_dn
            extra = ber_context(0x0B, ber_octets("dn:" + identity))
            return result_message(message.id, TAG_EXTENDED_RESPONSE, SUCCESS,
                                  "", "", extra)
        if oid == OID_PASSWORD_MODIFY:
            # deliberate demo refusal: the fixture only does simple binds,
            # and the component refuses to change a password over a simple
            # bind -- so this never succeeds here.
            raise LdapError(UNWILLING_TO_PERFORM, "",
                            "password modify requires a non-simple bind")
        raise LdapError(PROTOCOL_ERROR, "", f"unsupported extended op {oid}")


def _response_tag(request_tag: int) -> int:
    return {
        TAG_BIND_REQUEST: TAG_BIND_RESPONSE,
        TAG_SEARCH_REQUEST: TAG_SEARCH_RESULT_DONE,
        TAG_MODIFY_REQUEST: TAG_MODIFY_RESPONSE,
        TAG_ADD_REQUEST: TAG_ADD_RESPONSE,
        TAG_DEL_REQUEST: TAG_DEL_RESPONSE,
        TAG_MODDN_REQUEST: TAG_MODDN_RESPONSE,
        TAG_COMPARE_REQUEST: TAG_COMPARE_RESPONSE,
        TAG_EXTENDED_REQUEST: TAG_EXTENDED_RESPONSE,
    }.get(request_tag, TAG_EXTENDED_RESPONSE)


def parse_filter(tag: int, content: bytes) -> FilterNode:
    if tag == 0xA0:  # and
        return FilterNode("and", children=[parse_filter(*child)
                                           for child in ber_children(content)])
    if tag == 0xA1:  # or
        return FilterNode("or", children=[parse_filter(*child)
                                          for child in ber_children(content)])
    if tag == 0xA2:  # not
        child_tag, child_content = ber_children(content)[0]
        return FilterNode("not", child=parse_filter(child_tag, child_content))
    if tag == 0xA3:  # equalityMatch
        fields = ber_children(content)
        return FilterNode("equal", attr=ber_text(fields[0][1]),
                          value=ber_text(fields[1][1]))
    if tag == 0xA4:  # substrings
        fields = ber_children(content)
        attr = ber_text(fields[0][1])
        pieces = []
        for piece_tag, piece_content in ber_children(fields[1][1]):
            kind = {0x80: "initial", 0x81: "any", 0x82: "final"}[piece_tag]
            pieces.append((kind, ber_text(piece_content)))
        return FilterNode("substring", attr=attr, pieces=pieces)
    if tag == 0x87:  # present
        return FilterNode("present", attr=ber_text(content))
    if tag == 0xA5:  # greaterOrEqual
        fields = ber_children(content)
        return FilterNode("greater", attr=ber_text(fields[0][1]),
                          value=ber_text(fields[1][1]))
    if tag == 0xA6:  # lessOrEqual
        fields = ber_children(content)
        return FilterNode("less", attr=ber_text(fields[0][1]),
                          value=ber_text(fields[1][1]))
    raise ValueError(f"unsupported filter tag {tag:#x}")




# ---------------------------------------------------------------- server ----
class FixtureServer:
    def __init__(self, host: str, plain_port: int, tls_port: int,
                 size_limit: int = 4) -> None:
        self.host = host
        self.plain_port = plain_port
        self.tls_port = tls_port
        self.size_limit = size_limit  # small on purpose: paging is visible
        self.directory = Directory()
        self.tls_context: ssl.SSLContext | None = None
        self.stop_event = threading.Event()

    def serve_forever(self) -> None:
        sockets = []
        if self.tls_port:
            tls_socket = self._listen(self.tls_port)
            sockets.append(tls_socket)
            threading.Thread(target=self._accept_loop, args=(tls_socket, True),
                             daemon=True).start()
        if self.plain_port:
            plain_socket = self._listen(self.plain_port)
            sockets.append(plain_socket)
            threading.Thread(target=self._accept_loop, args=(plain_socket, False),
                             daemon=True).start()
        while not self.stop_event.wait(0.5):
            pass
        for sock in sockets:
            sock.close()

    def _listen(self, port: int) -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, port))
        sock.listen(16)
        return sock

    def _accept_loop(self, listener: socket.socket, is_tls: bool) -> None:
        while not self.stop_event.is_set():
            try:
                sock, _ = listener.accept()
            except OSError:
                return
            Connection(self, sock).start(is_tls)

    def status(self) -> dict:
        return {
            "pid": os.getpid(),
            "host": self.host,
            "uriLdaps": f"ldaps://{self.host}:{self.tls_port}",
            "uriStartTls": f"ldap://{self.host}:{self.plain_port}",
            "base": BASE_DN,
            "bindDN": BIND_DN,
            "password": BIND_PASSWORD,
            "caCert": str((RUN_DIR / "fixture-cert.pem").resolve()),
            "entries": len(self.directory.entries),
            "sizeLimit": self.size_limit,
        }


def make_certificate(directory: Path) -> Path:
    """Generate a self-signed server certificate for localhost (once)."""
    directory.mkdir(parents=True, exist_ok=True)
    cert = directory / "fixture-cert.pem"
    key = directory / "fixture-key.pem"
    if cert.is_file() and key.is_file():
        return cert
    subject = "/CN=localhost/O=ldap-demo/O=fixture"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(key), "-out", str(cert), "-days", "30",
         "-subj", subject,
         "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"],
        check=True, capture_output=True)
    return cert


def stop_running() -> bool:
    pid_file = RUN_DIR / "fixture.pid"
    if not pid_file.is_file():
        return False
    try:
        pid = int(pid_file.read_text().strip())
        os.kill(pid, signal.SIGTERM)
    except (ValueError, ProcessLookupError, PermissionError):
        pid_file.unlink(missing_ok=True)
        return False
    for _ in range(50):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.1)
    pid_file.unlink(missing_ok=True)
    return True


def write_status(path: str, server: FixtureServer) -> None:
    status = server.status()
    Path(path).write_text(json.dumps(status, indent=2) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description="Local LDAP fixture for ldap-demo")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--plain-port", type=int, default=LDAP_PORT_PLAIN)
    parser.add_argument("--tls-port", type=int, default=LDAP_PORT_TLS)
    parser.add_argument("--size-limit", type=int, default=4,
                        help="server size limit for unpaginated searches")
    parser.add_argument("--status", help="write a status JSON to this path")
    parser.add_argument("--stop", action="store_true", help="stop a running fixture")
    options = parser.parse_args()

    if options.stop:
        stopped = stop_running()
        print("fixture stopped" if stopped else "no fixture running")
        return 0

    RUN_DIR.mkdir(parents=True, exist_ok=True)
    pid_file = RUN_DIR / "fixture.pid"
    if pid_file.is_file():
        try:
            os.kill(int(pid_file.read_text().strip()), 0)
            print("fixture already running", file=sys.stderr)
            return 1
        except (ValueError, ProcessLookupError):
            pid_file.unlink(missing_ok=True)

    cert = make_certificate(RUN_DIR)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(RUN_DIR / "fixture-key.pem"))

    server = FixtureServer(options.host, options.plain_port, options.tls_port,
                           options.size_limit)
    server.tls_context = context

    pid_file.write_text(str(os.getpid()) + "\n")

    def shutdown(_signum: int, _frame: object) -> None:
        server.stop_event.set()

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)

    if options.status:
        write_status(options.status, server)
    print(json.dumps(server.status()), flush=True)

    try:
        server.serve_forever()
    finally:
        pid_file.unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    main()


def main() -> int:
    parser = argparse.ArgumentParser(description="Local LDAP fixture for ldap-demo")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--plain-port", type=int, default=LDAP_PORT_PLAIN)
    parser.add_argument("--tls-port", type=int, default=LDAP_PORT_TLS)
    parser.add_argument("--status", help="write a status JSON to this path")
    parser.add_argument("--stop", action="store_true", help="stop a running fixture")
    options = parser.parse_args()
    raise SystemExit("not implemented yet")


if __name__ == "__main__":
    main()
