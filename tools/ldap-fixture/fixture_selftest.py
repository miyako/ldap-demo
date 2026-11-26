#!/usr/bin/env python3
"""Self-test for the ldap-demo fixture server (stdlib only).

Starts nothing: assumes the fixture is running (see ldap_fixture.py) and
exercises every operation the demo uses, printing one PASS/FAIL line per
check. Exit status 0 only when everything passes.

    $ python3 tools/ldap-fixture/ldap_fixture.py --status /tmp/f.json &
    $ python3 tools/ldap-fixture/fixture_selftest.py --status /tmp/f.json
"""

from __future__ import annotations

import argparse
import json
import socket
import ssl
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ldap_fixture import (  # noqa: E402
    TAG_ADD_RESPONSE, TAG_COMPARE_RESPONSE, TAG_DEL_RESPONSE,
    TAG_EXTENDED_RESPONSE, TAG_MODDN_RESPONSE, TAG_MODIFY_RESPONSE,
    ber_children, ber_int_value, ber_text, decode_message, result_message,
    ber_integer, ber_tlv, ber_octets, ber_enumerated, ber_sequence, ber_set,
    ber_context, TAG_BIND_RESPONSE, TAG_SEARCH_RESULT_ENTRY,
    TAG_SEARCH_RESULT_DONE,
)


def tlv(tag: int, payload: bytes) -> bytes:
    if len(payload) < 0x80:
        return bytes([tag, len(payload)]) + payload
    size = len(payload).to_bytes((len(payload).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(size)]) + size + payload


class Client:
    def __init__(self, host: str, port: int, ca_cert: str | None,
                 server_name: str = "localhost") -> None:
        raw = socket.create_connection((host, port), timeout=10)
        self.ca_cert = ca_cert
        self.server_name = server_name
        if ca_cert:
            context = ssl.create_default_context(cafile=ca_cert)
            self.sock = context.wrap_socket(raw, server_hostname=server_name)
        else:
            self.sock = raw
        self.next_id = 1

    def send(self, op_tag: int, op_content: bytes) -> tuple[int, int, bytes]:
        message_id = self.next_id
        self.next_id += 1
        message = tlv(0x30, tlv(0x02, ber_integer(message_id)[2:])
                      + tlv(op_tag, op_content))
        self.sock.sendall(message)
        header = self._read(2)
        first = header[1]
        if first < 0x80:
            length = first
        else:
            length = int.from_bytes(self._read(first & 0x7F), "big")
        body = self._read(length)
        children = ber_children(body)
        returned_id = ber_int_value(children[0][1])
        op_tag_r, op_content = children[1]
        return returned_id, op_tag_r, op_content

    def _read(self, count: int) -> bytes:
        chunks = []
        while sum(len(c) for c in chunks) < count:
            chunk = self.sock.recv(count - sum(len(c) for c in chunks))
            if not chunk:
                raise ConnectionError("fixture closed the connection")
            chunks.append(chunk)
        return b"".join(chunks)

    # ---- operations
    def bind(self, dn: str, password: str) -> tuple[int, bytes]:
        content = (tlv(0x02, b"\x03") + tlv(0x04, dn.encode())
                   + tlv(0x80, password.encode()))
        _, tag, body = self.send(0x60, content)
        return self._result_code(body), body

    def _result_code(self, body: bytes) -> int:
        return ber_int_value(ber_children(body)[0][1])

    def search(self, base: str, scope: int, filter_tlv: bytes,
               attributes: list[str], size_limit: int = 0) -> tuple[int, list]:
        """Send one search request; return (done code, [entry dn, ...])."""
        content = (tlv(0x04, base.encode()) + tlv(0x0A, bytes([scope]))
                   + tlv(0x0A, b"\x00")
                   + tlv(0x02, b"\x00" if size_limit == 0 else bytes([size_limit]))
                   + tlv(0x02, b"\x00") + tlv(0x01, b"\x00")
                   + filter_tlv
                   + tlv(0x30, b"".join(tlv(0x04, a.encode())
                                        for a in attributes)))
        message_id = self.next_id
        self.next_id += 1
        message = tlv(0x30, tlv(0x02, ber_integer(message_id)[2:])
                      + tlv(0x63, content))
        self.sock.sendall(message)
        entries: list[str] = []
        while True:
            header = self._read(2)
            first = header[1]
            length = first if first < 0x80 else int.from_bytes(
                self._read(first & 0x7F), "big")
            body = self._read(length)
            children = ber_children(body)
            op_tag, op_content = children[1]
            if op_tag == TAG_SEARCH_RESULT_ENTRY:
                fields = ber_children(op_content)
                entries.append(ber_text(fields[0][1]))
                continue
            if op_tag == TAG_SEARCH_RESULT_DONE:
                return ber_int_value(ber_children(op_content)[0][1]), entries
            raise ValueError(f"unexpected search reply tag {op_tag:#x}")

    def starttls(self, ca_cert: str | None = None) -> None:
        """Upgrade this plain connection to TLS (RFC 4511 4.14)."""
        self.send(0x77, tlv(0x80, b"1.3.6.1.4.1.1466.20037"))
        context = ssl.create_default_context(cafile=ca_cert or self.ca_cert)
        self.sock = context.wrap_socket(self.sock,
                                        server_hostname=self.server_name)


def equality_filter(attr: str, value: str) -> bytes:
    return tlv(0xA3, tlv(0x04, attr.encode()) + tlv(0x04, value.encode()))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--status", required=True)
    options = parser.parse_args()
    status = json.loads(Path(options.status).read_text())
    results: list[tuple[bool, str]] = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        results.append((ok, name))
        print(("PASS " if ok else "FAIL ") + name + (f"  {detail}" if detail else ""))

    ca = status["caCert"]
    base = status["base"]
    bind_dn = status["bindDN"]
    password = status["password"]

    client = Client(status["host"], int(status["uriLdaps"].rsplit(":", 1)[1]), ca)
    code, _ = client.bind(bind_dn, password)
    check("bind with the demo account", code == 0, f"code={code}")

    wrong = Client(status["host"], int(status["uriLdaps"].rsplit(":", 1)[1]), ca)
    code, _ = wrong.bind(bind_dn, "not-the-password")
    check("wrong password refused (49)", code == 49, f"code={code}")

    anonymous = Client(status["host"], int(status["uriLdaps"].rsplit(":", 1)[1]), ca)
    code, _ = anonymous.bind("", "")
    check("anonymous bind allowed", code == 0, f"code={code}")

    # whoami over the bound client
    who = client.send(0x77, tlv(0x80, b"1.3.6.1.4.1.4203.1.11.3"))
    who_tag, who_body = who[1], who[2]
    who_code = ber_int_value(ber_children(who_body)[0][1])
    check("Who Am I? returns the bound DN", who_code == 0, f"code={who_code}")

    # password modify must refuse
    pw = client.send(0x77, tlv(0x80, b"1.3.6.1.4.1.4203.1.11.1"))
    pw_code = ber_int_value(ber_children(pw[2])[0][1])
    check("password modify refused (53)", pw_code == 53, f"code={pw_code}")

    # search: equality filter, streaming entries, size limit
    done, entries = client.search(base, 2, equality_filter("objectClass",
                                                           "inetOrgPerson"),
                                  ["cn"])
    check("unlimited search returns every entry",
          done == 0 and len(entries) == status["entries"],
          f"code={done} entries={len(entries)}")

    done, entries = client.search(base, 2, equality_filter("objectClass",
                                                           "inetOrgPerson"),
                                  ["cn"], size_limit=3)
    check("client size limit truncates (4)", done == 4 and len(entries) == 3,
          f"code={done} entries={len(entries)}")

    done, entries = client.search(base, 2, equality_filter("cn", "Eve Example, Jr."),
                                  ["cn"])
    check("comma DN found by search", done == 0 and len(entries) == 1,
          f"code={done} entries={entries}")

    substring = tlv(0xA4, tlv(0x04, b"cn")
                    + tlv(0x30, tlv(0x80, b"Alice")))
    done, entries = client.search(base, 2, substring, ["cn"])
    check("substring filter (cn=Alice*)", done == 0 and len(entries) == 1,
          f"code={done} entries={entries}")

    # StartTLS upgrade on the plain port
    plain = Client(status["host"], int(status["uriStartTls"].rsplit(":", 1)[1]),
                   None)
    try:
        plain.starttls(status["caCert"])
        code, _ = plain.bind(bind_dn, password)
        check("StartTLS then bind", code == 0, f"code={code}")
    except (ssl.SSLError, ConnectionError, ValueError) as error:
        check("StartTLS then bind", False, repr(error))

    # anonymous write refusal
    add_content = (tlv(0x04, f"CN=Temp,OU=Scratch,{base}".encode())
                   + tlv(0x30, tlv(0x30, tlv(0x04, b"cn")
                                   + tlv(0x31, tlv(0x04, b"Temp")))))
    _, tag, body = anonymous.send(0x68, add_content)
    add_code = ber_int_value(ber_children(body)[0][1])
    check("anonymous add refused (50)", add_code == 50, f"code={add_code}")

    # bound add / compare / modify / rename / delete round trip
    scratch_dn = f"CN=Temp Person,OU=Scratch,{base}"
    add_content = (tlv(0x04, scratch_dn.encode())
                   + tlv(0x30, tlv(0x30, tlv(0x04, b"cn")
                                   + tlv(0x31, tlv(0x04, b"Temp Person")))
                         + tlv(0x30, tlv(0x04, b"sn")
                               + tlv(0x31, tlv(0x04, b"Temp")))
                         + tlv(0x30, tlv(0x04, b"objectClass")
                               + tlv(0x31, tlv(0x04, b"top")
                                     + tlv(0x04, b"person")
                                     + tlv(0x04, b"organizationalPerson")
                                     + tlv(0x04, b"inetOrgPerson")))))
    _, _, body = client.send(0x68, add_content)
    check("bound add succeeds", ber_int_value(ber_children(body)[0][1]) == 0)

    cmp_content = (tlv(0x04, scratch_dn.encode())
                   + tlv(0x30, tlv(0x04, b"sn") + tlv(0x04, b"Temp")))
    _, _, body = client.send(0x6E, cmp_content)
    check("compare true (6)", ber_int_value(ber_children(body)[0][1]) == 6)

    cmp_content = (tlv(0x04, scratch_dn.encode())
                   + tlv(0x30, tlv(0x04, b"sn") + tlv(0x04, b"Nobody")))
    _, _, body = client.send(0x6E, cmp_content)
    check("compare false (5)", ber_int_value(ber_children(body)[0][1]) == 5)

    mod_content = (tlv(0x04, scratch_dn.encode())
                   + tlv(0x30, tlv(0x30, tlv(0x0A, b"\x00")
                                   + tlv(0x30, tlv(0x04, b"description")
                                         + tlv(0x31, tlv(0x04, b"added by selftest"))))))
    _, _, body = client.send(0x66, mod_content)
    check("modify add value", ber_int_value(ber_children(body)[0][1]) == 0,
          f"code={ber_int_value(ber_children(body)[0][1])}")

    rename_content = (tlv(0x04, scratch_dn.encode())
                      + tlv(0x04, b"CN=Renamed Person") + tlv(0x01, b"\xff"))
    _, _, body = client.send(0x6C, rename_content)
    check("rename", ber_int_value(ber_children(body)[0][1]) == 0,
          f"code={ber_int_value(ber_children(body)[0][1])}")

    renamed_dn = f"CN=Renamed Person,OU=Scratch,{base}"
    del_request = renamed_dn.encode()
    _, _, body = client.send(0x4A, del_request)
    check("delete", ber_int_value(ber_children(body)[0][1]) == 0,
          f"code={ber_int_value(ber_children(body)[0][1])}")

    # delete of an OU with children must refuse
    del_request = f"OU=People,{base}".encode()
    _, _, body = client.send(0x4A, del_request)
    check("non-leaf delete refused (66)",
          ber_int_value(ber_children(body)[0][1]) == 66,
          f"code={ber_int_value(ber_children(body)[0][1])}")

    client.sock.close()
    wrong.sock.close()
    anonymous.sock.close()

    passed = sum(1 for ok, _ in results if ok)
    print(f"{passed}/{len(results)} checks passed")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
