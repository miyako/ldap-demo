# Chokepoints, fails and findings

Notes from building this demo against 4D 21.2 LTS (tool4d 100694) and
`miyako/ldap 0.1.4`. Each item is something that cost real debugging time and
is likely to bite the next project.

## Component and dependency handling

1. **`dependencies.json` must exist before the first open.** A project opened
   without it triggers a modal "import components" dialog that blocks headless
   `tool4d` runs indefinitely. Commit the file with the project
   (`{"version":2100,"dependencies":{}}` when there are none).

2. **The dependency pin key is `version`, not `tag`.**
   `{"github":"miyako/ldap","version":"0.1.4"}` resolves; the same object with
   `"tag":"0.1.4"` is silently ignored. (Proposed edit to the skills: the
   4dproject skill should say `version` explicitly.)

3. **tool4d does not resolve dependencies.** The dependency manager runs in 4D,
   not in tool4d, so a headless run on a fresh clone cannot see the component.
   Workaround (used by `tools/resolve_dependency.py`): download the release ZIP,
   unpack it to `.local-components/<name>.4dbase` and map it in
   `environment4d.json` — tool4d honours that file, 4D ignores it.

4. **`4dlsp install-components` fails on macOS 21.2** with
   `waiting for dependency/installComponents/done: failed to read LSP header:
   Resource temporarily unavailable (os error 35)` — and exits 0 despite the
   failure. Do not trust its exit code; stage components manually (see above).

5. **`4dlsp check-syntax` needs an explicit `[FILES]` list.** Relying on its
   project auto-anchor fails with `failed to fill whole buffer` when the
   auto-selected anchor is a submodule asset.

6. **Staged components produce bogus analyzer diagnostics.** With the component
   present only through `.local-components`, validation reports
   `The class cs.ldap is unknown` plus 550.x warnings for every component call.
   They are noise, not errors — filter them and rely on the runtime smoke test.

## 4D language

7. **Parenthesise concatenation inside comparisons.**
   `$ok:=($entry.dn="CN=x,"+$base)` throws *“4D was expecting a text
   expression”* at runtime; `$ok:=($entry.dn=("CN=x,"+$base))` works. The
   comparison binds tighter than expected, so the unparenthesised `+` is parsed
   against the comparison result. The component's own source carries the same
   warning as a comment.

8. **`#DECLARE` rejects `Formula` and `4D.Formula` parameter types** (syntax
   error / unknown class). Declare the parameter `: Object` and call it with
   `.call()`.

9. **`JSON Stringify` pretty-print is the `*` wildcard in 4D 21.2.**
   `JSON Stringify($obj; *)` pretty-prints with tabs. `JSON Stringify($obj; "  ")`
   and `JSON Stringify($obj; True)` both throw *“4D was expecting a '*'”* at
   parse time, and a third parameter is rejected at runtime. (The 4dcli skill
   already uses the `*` form; other documentation still describes a
   Boolean/pattern second parameter.)

10. **`changePassword` takes two arguments.** `changePassword(password; options)` —
    the options object is not optional in the class signature; calling with one
    argument fails to parse. It is also refused by design with a simple bind
    (`error.code: "unsupported"`), because the new password is piped on stdin.

11. **Undefined is not Text.** Passing an undefined JSON property as a Text
    parameter throws *“4D was expecting a text expression”* with no method
    context — the runner/4D split (see 13) made this look like a form bug.

12. **`Get 4D folder(Database folder)` returns the repository root**, i.e. the
    parent of the folder containing the `.4DProject` — not the `Project/`
    folder itself. Paths such as `tools/…` hang directly off it.

13. **`QUIT 4D <status>` under tool4d prints a benign diagnostic**
    (`[37] A ":=" was expected`) during shutdown and does **not** propagate the
    status to tool4d's exit code (always 0). `QUIT 4D` without an argument is
    quiet. Harnesses must check the report file, not the exit code or stderr.

## Harness and fixture

14. **Delete the input file before starting the fixture.** A status/input JSON
    left over from a previous run is read by the harness, then overwritten by
    the fresh fixture — the tool4d process sees a half-migrated file.
    `run_smoke.py` unlinks it before spawning.

15. **The component's `caCert` option takes PEM text or base64 DER — not a
    path.** Passing a path produces CLI TLS errors far from the cause.

16. **Bind failures classify as `authentication`, not `ldap`/49.** The CLI exit
    code (4) drives the classification; the LDAP result code 49 only appears in
    the message text. Likewise a size-limit search returns `ok:false` with
    `error.resultCode: 4` and **no partial entries**.

17. **`whoami` returns the CLI's formatted output** (`-dn: CN=…`), so match with
    `Position(...)`, not equality.

18. **The fixture certificate needs the serverAuth EKU** or macOS TLS clients
    refuse it, and Apple's `ldapsearch` ignores `LDAPTLS_CACERT` — test with
    `openssl s_client` instead. The bundled `ldap` CLI wants the CA as
    `--ca-cert=<PEM>` (multi-line value in one argv element).

19. **Shell trap for harness authors:** `cd X && cmd &` backgrounds the `cd`,
    so the following statements run in the original directory. Use an explicit
    working directory (or a subshell) — this produced a whole class of
    “wrong project” failures during debugging.

20. **Dead code can hide behind a blocking loop.** The fixture originally had a
    duplicated trailing `def main()` that raised `SystemExit("not implemented
    yet")` — unreachable because the first `main` blocks in `serve_forever()`,
    but a landmine for anyone reordering the file.
