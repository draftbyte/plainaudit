# plainaudit

A single-file Python CLI that reads a directory and writes an `AUDIT_PACKET.md`
review aid: a file inventory with sha256 hashes, lines matching a small
auditable pattern list, an import table, and a blank `CHECKED` section a human
fills in by hand.

**Review aid. Not a security verdict.** A clean packet is not a review.

## What this is not

Said in ordinary sentences:

- It does not find vulnerabilities. It finds lines that match patterns.
- A clean packet is not a review. It does not score the code and it does not
  decide that anything is safe.
- It does not send the source anywhere. There is no network code in it; it is
  stdlib-only and fully offline. It never uploads anything.
- It does not parse languages properly. It scans lines with regular
  expressions that require a call-like or assignment-like shape. Clever
  evasion defeats it trivially; that is expected, not a bug being fixed later.
- It is the wrong tool if you need a scanner that an attacker must not be
  able to evade. Secret scanners and Semgrep exist and are more thorough;
  using both plainaudit and a real scanner is a success, not a conflict.
- The findings are informational. The program exits 0 even when it finds
  things, because a non-zero exit for findings would turn the aid into a
  false certification gate.

## Install and usage

No install step needed: Python 3.9+ (standard library only), download
`plainaudit.py` or clone the repo, and run it.

```
python3 plainaudit.py <directory>              # writes AUDIT_PACKET.md beside you
python3 plainaudit.py <directory> -o out.md
python3 plainaudit.py <directory> --check-note CHECKED.md
```

Options:

| Flag | Meaning |
|---|---|
| `-o FILE` | output packet path (default `AUDIT_PACKET.md` beside the invocation, never silently inside the tree) |
| `--force` | overwrite an existing output; without it an existing packet is a refusal (exit 2), because packets may hold human notes |
| `--max-files N` | stop the walk after N files (default 5000); the packet says the cap was hit |
| `--max-bytes N` | stop the walk after N total bytes (default 50000000); the packet says the cap was hit |
| `--check-note FILE` | check a filled `CHECKED.md` instead of writing a packet |

Exit codes: `0` packet written (findings included); `2` usage error (bad
arguments, rejected `--check-note`, existing output without `--force`); `3`
IO error (unreadable path, unwritable output).

## What the packet contains

1. Banner: "Review aid. Not a security verdict."
2. Path, UTC time, version, git revision if `git rev-parse HEAD` works
   ("revision unknown" otherwise; git is not required).
3. Counts: files considered, skipped, bytes hashed.
4. File inventory: path, size, sha256. Binary-looking files (a NUL byte in
   the first 8 KiB), `.gitignore`-matched files, and hidden files are listed
   as skipped so nothing is invisible. Skip dirs (`.git`, `node_modules`,
   `__pycache__`, `dist`, `.venv`, ...) and the skip policy are printed in
   the packet — not hidden.
5. Findings: path, line number, pattern name, one-line reason, trimmed line.
   Capped per file (20) and in total (500); caps are reported when hit.
6. Import table: top-level module names imported from `.py` files, split
   stdlib vs external-looking by a literal 3.9-era name list (heuristic).
7. Dependency files seen (`requirements.txt`, `pyproject.toml`,
   `package.json`, `go.mod`, `Cargo.toml`, ...), and whether a lockfile was
   beside them. Presence only; nothing is resolved or downloaded.
8. A `CHECKED` skeleton with every field blank. The program never checks a
   box for you.

## The pattern list

Small enough to read in one sitting. Every pattern has a fixture that
triggers it and a fixture that must not (see `test_plainaudit.py`).
Heuristic patterns; not exhaustive; not a vulnerability scanner.

| Pattern | Matches |
|---|---|
| `process_exec_os_system` | `os.system(` |
| `process_exec_subprocess_shell` | `subprocess.*(... shell=True)` |
| `process_exec_os_popen` | `os.popen(` |
| `process_spawn` | `os.exec*(` / `os.spawn*(` |
| `dynamic_eval_eval` | `eval(` |
| `dynamic_eval_exec` | `exec(` |
| `dynamic_eval_pickle` | `pickle.load(s)(` |
| `dynamic_eval_yaml` | `yaml.load(` without `Loader` |
| `eval_lang_neutral` | `curl ... | sh`, `Invoke-Expression` |
| `net_socket` | `socket.socket(` |
| `net_urlopen` | `urlopen(` |
| `net_http_client` | `http.client.HTTP(S)Connection(` |
| `net_requests` | `requests.get/post/...(` |
| `secret_aws_key` | `AKIA` + 16 uppercase/digits |
| `secret_aws_prefix` | `aws_access_key_id = <literal>` |
| `secret_github_token` | `ghp_/gho_/ghu_/ghs_/ghr_...` |
| `secret_generic_api_key` | `api_key`/`secret_key`/`access_token` assigned a literal string |
| `secret_private_key_block` | `-----BEGIN ... PRIVATE KEY-----` |

Notations considered: Python call-shaped lines only, plus a few
language-neutral strings. No high-entropy secret heuristics (noisy); no
parsing of other languages.

## --check-note

`--check-note path/to/CHECKED.md` is a boundary check, not sincerity
detection. It rejects a note whose `did_not_check` field is missing, empty,
or placeholder text (`todo`, `none`, `n/a`, `tbd`, `-`) — exit 2. It accepts
a note that names real gaps — exit 0. A person can still write a bad note
that passes; the tool's job is to make an empty boundary slightly harder,
not to judge prose. The `limits` field must also be filled.

## .gitignore-lite

Honors the top-level `.gitignore` with simple patterns: plain names,
leading-`/` names, trailing-`/` directory rules, `#` comments, and simple
`*` globs. **Not** supported: negation (`!`), nested `.gitignore` files,
`**` patterns. Hidden directories are skipped. This is a documented
simplification, not a full gitignore reimplementation.

## Example packet (real output)

Generated by running `python3 plainaudit.py . -o /tmp/packet_self.md` on this
repository's own directory (real output, excerpted):

```markdown
# AUDIT_PACKET.md

> **Review aid. Not a security verdict.** Matching nothing does
> not mean the tree is safe. A clean packet is not a review.

- Tree reviewed: `/workspace/draftbyte/newrepos/plainaudit`
- Generated (UTC): 2026-12-04 09:12:44Z
- plainaudit version: 0.1.0
- Git revision: <local commit at generation time>

## Summary

| | |
|---|---|
| Files considered (hashed + scanned) | 5 |
| Bytes hashed | 49.2 KiB |
| Binary-looking files skipped (listed below) | 0 |
| Files ignored by .gitignore-lite | 0 |
| Hidden files skipped | 0 |
| Findings (informational) | 40 |
```

Findings excerpt from the same real run — the tool flags its own README and
test fixtures, which is expected: a tool that scans lines cannot tell a
pattern definition from a call. A finding is a prompt to look, not a defect:

```markdown
| File | Line | Pattern | Why | Text |
|---|---|---|---|---|
| `README.md` | 83 | `process_exec_os_system` | shell command execution via os.system( | `\| `process_exec_os_system` \| `os.system(` \|` |
| `README.md` | 92 | `net_socket` | raw socket constructor socket.socket( | `\| `net_socket` \| `socket.socket(` \|` |
| `plainaudit.py` | 56 | `process_exec_os_system` | shell command execution via os.system( | `("process_exec_os_system", "shell command execution via os.system(",` |
| `test_plainaudit.py` | 60 | `secret_aws_key` | AWS access key id (AKIA...) | `'aws_id = "AKIAIO...MPLE"\n'` |
```

(The README and test rows are the tool matching its own documentation and
fixtures. That is a known, documented limitation of line scanning.)

Import table excerpt from the same run:

```markdown
| Module | Stdlib? | Imported in |
|---|---|---|
| `argparse` | yes | `plainaudit.py` |
| `fnmatch` | yes | `plainaudit.py` |
| `subprocess` | yes | `plainaudit.py` |
```

## Tests and CI

```
./run_tests.sh          # or: python3 -m unittest test_plainaudit -v
```

22 tests, stdlib `unittest` only, offline: findings, false-positive fixtures
for every pattern, binary skip, `.gitignore` and hidden dirs, both caps,
overwrite refusal, blank CHECKED skeleton, import table, check-note
accept/reject, exit codes, a no-network-stack source scan (a development
check, not a proof), and an end-to-end subprocess run.

CI: `.github/workflows/ci.yml` runs the suite on CPython 3.9–3.12.

## License

MIT. Copyright (c) 2026 DraftByte.
