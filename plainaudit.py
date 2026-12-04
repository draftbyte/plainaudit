#!/usr/bin/env python3
# Assisted-by: AI-drafted (Hermes agent) per the repo AI policy;
# content is self-reported and pending human review.
"""plainaudit — build a markdown review packet for a directory tree.

A single-file, stdlib-only, offline CLI. It inventories files, quotes lines
that match a small auditable pattern list, and leaves the review itself to a
human. Review aid. Not a security verdict. A clean packet is not a review.

Exit codes:
  0 packet written (findings are informational, NOT a security gate)
  2 usage error (bad arguments, rejected --check-note,
     existing output without --force)
  3 IO error (unreadable path, unwritable output)
"""

import argparse
import datetime
import fnmatch
import hashlib
import os
import re
import subprocess
import sys

VERSION = "0.1.0"

# ---------------------------------------------------------------------------
# Skip policy — printed in the packet so it is not a hidden policy.
# ---------------------------------------------------------------------------

SKIP_DIR_NAMES = (
    ".git", ".hg", ".svn", "node_modules", "__pycache__", "dist",
    "build", ".venv", "venv", ".tox", ".mypy_cache", ".pytest_cache",
    ".eggs", "target", ".idea", ".vscode",
)

MAX_LINE_QUOTE = 120       # trim quoted finding lines to this width
BINARY_SNIFF_BYTES = 8192  # NUL byte in first 8 KiB => binary-looking
DEFAULT_MAX_FILES = 5000
DEFAULT_MAX_BYTES = 50000000
TOTAL_FINDINGS_CAP = 500
PER_FILE_FINDINGS_CAP = 20


# ---------------------------------------------------------------------------
# Pattern table. Every pattern: (name, reason, compiled regex).
# Line-oriented and call-shaped on purpose: they scan lines, they do not
# parse languages. They miss clever evasion; that is documented in the
# README, not hidden. Each pattern has fixtures that trigger it and fixtures
# that must NOT trigger it (see test_plainaudit.py).
# ---------------------------------------------------------------------------

PATTERNS = [
    # --- process execution ---
    ("process_exec_os_system", "shell command execution via os.system(",
     re.compile(r"(?<![\w.])os\.system\s*\(")),
    ("process_exec_subprocess_shell", "subprocess call with shell=True",
     re.compile(r"subprocess\.\w+\([^)]*shell\s*=\s*True")),
    ("process_exec_os_popen", "shell command execution via os.popen(",
     re.compile(r"(?<![\w.])os\.popen\s*\(")),
    ("process_spawn", "process spawning (os.exec*/os.spawn*)",
     re.compile(r"(?<![\w.])os\.(?:exec\w*|spawn\w*)\s*\(")),
    ("dynamic_eval_eval", "dynamic evaluation via eval(",
     re.compile(r"(?<![\w.])eval\s*\(")),
    ("dynamic_eval_exec", "dynamic execution via exec(",
     re.compile(r"(?<![\w.])exec\s*\(")),
    ("dynamic_eval_pickle", "unsafe deserialization via pickle.load(s)(",
     re.compile(r"(?<![\w.])pickle\.loads?\s*\(")),
    ("dynamic_eval_yaml", "yaml.load( without an explicit Loader",
     re.compile(r"(?<![\w.])yaml\.load\s*\((?![^)]*Loader)")),
    ("eval_lang_neutral",
     "language-neutral eval pattern (curl | sh, Invoke-Expression)",
     re.compile(r"curl[^#\n]*\|\s*(?:ba)?sh\b|Invoke-Expression")),

    # --- network constructors ---
    ("net_socket", "raw socket constructor socket.socket(",
     re.compile(r"(?<![\w.])socket\.socket\s*\(")),
    ("net_urlopen", "URL fetch via urlopen(",
     re.compile(r"(?<![\w.])urlopen\s*\(")),
    ("net_http_client", "http.client HTTP(S)Connection(",
     re.compile(r"(?<![\w.])http\.client\.(?:HTTP|HTTPS)Connection\s*\(")),
    ("net_requests", "requests library call (requests.get/post/...)",
     re.compile(r"(?<![\w.])requests\.(?:get|post|put|delete|head|patch|request)\s*\(")),

    # --- secrets-like strings ---
    ("secret_aws_key", "AWS access key id (AKIA...)",
     re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("secret_aws_prefix", "aws_access_key_id assignment with a literal value",
     re.compile(r"(?i)\baws_access_key_id\s*[:=]\s*['\"]?(?:AKIA|wJalr)[0-9A-Za-z/+]*")),
    ("secret_github_token", "GitHub token (ghp_/gho_/ghu_/ghs_/ghr_...)",
     re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("secret_generic_api_key",
     "api_key/secret_key/access_token assigned a literal string value",
     re.compile(r"(?i)\b(?:api[_-]?key|api[_-]?secret|secret[_-]?key|access_token)"
                r"\s*[:=]\s*['\"][^'\"]{8,}['\"]")),
    ("secret_private_key_block", "PEM private key header",
     re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----")),
]


# ---------------------------------------------------------------------------
# .gitignore-lite
# ---------------------------------------------------------------------------

def load_gitignore_rules(root):
    """Parse the top-level .gitignore into simple rules.

    Honors: blank lines, '#' comments, plain names, leading-'/' names,
    trailing-'/' directory rules, and simple '*' globs. NOT supported
    (documented limitation): negation ('!'), nested .gitignore files,
    '**' patterns.
    """
    rules = []
    try:
        with open(os.path.join(root, ".gitignore"), "r",
                  encoding="utf-8", errors="replace") as f:
            text = f.read()
    except OSError:
        return rules
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("!"):
            continue
        is_dir = line.endswith("/")
        line = line.rstrip("/").lstrip("/")
        if not line:
            continue
        rules.append((line, is_dir))
    return rules


def gitignore_match(rel_posix, rules):
    """True if rel_posix (posix-style, relative to root) matches any rule.
    A rule matches if any path component equals the pattern (or matches a
    '*' glob). A directory rule also matches files under a matching dir."""
    parts = rel_posix.split("/")
    for pattern, is_dir_rule in rules:
        if is_dir_rule:
            # dir rule: matches files whose ancestor dir matches the rule
            if any(p == pattern or ("*" in pattern and fnmatch.fnmatch(p, pattern))
                   for p in parts[:-1]):
                return True
        for p in parts:
            if p == pattern or ("*" in pattern and fnmatch.fnmatch(p, pattern)):
                return True
    return False


# ---------------------------------------------------------------------------
# Walking and hashing
# ---------------------------------------------------------------------------

def looks_binary(path):
    """Skip rule: a NUL byte in the first 8 KiB means binary-looking."""
    try:
        with open(path, "rb") as f:
            return b"\x00" in f.read(BINARY_SNIFF_BYTES)
    except OSError:
        return True


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def walk_tree(root, rules, max_files, max_bytes):
    """Walk root. Returns (entries, stats).

    entries: list of dicts {rel, kind, ...} with kind in
      'file' | 'binary' | 'ignored' | 'hidden'
    Caps: stops early and reports it in stats instead of growing without
    bound. Hidden dirs and SKIP_DIR_NAMES are pruned and listed as skipped.
    """
    entries = []
    stats = {"files_considered": 0, "bytes_hashed": 0,
             "hit_file_cap": False, "hit_byte_cap": False,
             "skipped_dirs": [], "skipped_binary": 0, "skipped_ignored": 0,
             "skipped_hidden": 0}
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = os.path.relpath(dirpath, root)
        rel_dir_posix = "" if rel_dir == "." else rel_dir.replace(os.sep, "/")
        pruned = sorted(
            d for d in dirnames
            if d in SKIP_DIR_NAMES
            or (d.startswith(".") and rel_dir_posix == ""))
        stats["skipped_dirs"].extend(
            (rel_dir_posix + "/" + d) if rel_dir_posix else d for d in pruned)
        dirnames[:] = [d for d in dirnames
                       if d not in SKIP_DIR_NAMES and not d.startswith(".")]
        for name in sorted(filenames):
            rel = (rel_dir_posix + "/" + name) if rel_dir_posix else name
            rel_posix = rel.replace(os.sep, "/")
            if name.startswith("."):
                entries.append({"rel": rel_posix, "kind": "hidden"})
                stats["skipped_hidden"] += 1
                continue
            if gitignore_match(rel_posix, rules):
                entries.append({"rel": rel_posix, "kind": "ignored"})
                stats["skipped_ignored"] += 1
                continue
            abs_path = os.path.join(dirpath, name)
            try:
                size = os.path.getsize(abs_path)
            except OSError:
                entries.append({"rel": rel_posix, "kind": "hidden"})
                stats["skipped_hidden"] += 1
                continue
            if stats["files_considered"] >= max_files:
                stats["hit_file_cap"] = True
                return entries, stats
            if stats["bytes_hashed"] + size > max_bytes:
                stats["hit_byte_cap"] = True
                return entries, stats
            if looks_binary(abs_path):
                entries.append({"rel": rel_posix, "kind": "binary"})
                stats["skipped_binary"] += 1
                continue
            stats["files_considered"] += 1
            stats["bytes_hashed"] += size
            entries.append({"rel": rel_posix, "kind": "file",
                            "abs": abs_path, "size": size})
    return entries, stats


# ---------------------------------------------------------------------------
# Scanning
# ---------------------------------------------------------------------------

def scan_file(abs_path):
    """Return (findings, hit_per_file_cap).
    findings: (line_no, pattern_name, reason, trimmed_line)."""
    findings = []
    try:
        with open(abs_path, "r", encoding="utf-8", errors="replace") as f:
            for i, line in enumerate(f, 1):
                stripped = line.rstrip("\r\n")
                for name, reason, rx in PATTERNS:
                    if rx.search(stripped):
                        findings.append(
                            (i, name, reason, stripped.strip()[:MAX_LINE_QUOTE]))
                        break
                if len(findings) >= PER_FILE_FINDINGS_CAP:
                    return findings, True
    except OSError:
        pass
    return findings, False


# ---------------------------------------------------------------------------
# Import table (stdlib vs external, by heuristic)
# ---------------------------------------------------------------------------

# 3.9-era stdlib top-level module names. Deliberately a plain literal list:
# sys.stdlib_module_names only exists on 3.10+, and the list is part of the
# auditable surface. A name outside this set is reported as external-looking.
STDLIB_NAMES = frozenset("""
    __future__ _thread abc aifc antigravity argparse array ast asynchat
    asyncio asyncore atexit audioop base64 binascii bisect builtins bz2
    calendar cgitb chunk cmath cmd code collections colorsys compileall
    concurrent configparser contextlib contextvars copy copyreg cProfile
    crypt csv ctypes curses dataclasses datetime dbm decimal difflib dis
    distutils doctest email encodings ensurepip enum errno faulthandler
    filecmp fileinput fnmatch formatter fractions ftplib functools gc
    getopt getpass gettext glob graphlib grp gzip hashlib heapq hmac html
    http idlelib imaplib imghdr importlib inspect io ipaddress itertools
    json keyword lib2to3 linecache locale logging lzma mailbox mailcap
    marshal math mimetypes mmap modulefinder multiprocessing
    netrc nis nntplib numbers opcode operator optparse os pathlib pdb
    pickle pickletools pipes pkgutil platform plistlib poplib posix
    posixpath pprint profile pstats pty pwd py_compile pyclbr pydoc
    queue quopri random re readline reprlib resource rlcompleter runpy
    sched secrets select selectors shelve shlex shutil signal site
    smtpd smtplib sndhdr socket socketserver spwd sqlite3 ssl stat
    statistics string stringprep struct subprocess sunau symtable sys
    sysconfig syslog tabnanny tarfile telnetlib tempfile termios
    textwrap threading time timeit tkinter token tokenize trace traceback
    tracemalloc tty turtle turtledemo types typing unicodedata unittest
    urllib uu uuid venv warnings wave weakref webbrowser winreg
    winsound wsgiref xdrlib xml xmlrpc zipapp zipfile zipimport zlib
""".split())

IMPORT_RE = re.compile(r"^[ \t]*(?:from[ \t]+([\w.]+)|import[ \t]+([\w.]+))",
                       re.M)


def imports_of(text):
    for m in IMPORT_RE.finditer(text):
        dotted = m.group(1) or m.group(2)
        top = dotted.split(".")[0]
        if top and top != "__main__":
            yield top


def is_stdlib_name(name):
    return name in STDLIB_NAMES or name in sys.builtin_module_names


# ---------------------------------------------------------------------------
# Dependency-looking files (presence only; no resolution, no downloads)
# ---------------------------------------------------------------------------

DEP_FILES = ("requirements.txt", "pyproject.toml", "package.json",
             "go.mod", "Cargo.toml", "Pipfile", "setup.py")
LOCK_FOR = {
    "requirements.txt": ("requirements.lock", "Pipfile.lock"),
    "pyproject.toml": ("poetry.lock", "uv.lock", "pdm.lock"),
    "package.json": ("package-lock.json", "yarn.lock", "pnpm-lock.yaml"),
    "go.mod": ("go.sum",),
    "Cargo.toml": ("Cargo.lock",),
    "Pipfile": ("Pipfile.lock",),
}


# ---------------------------------------------------------------------------
# CHECKED.md skeleton and --check-note
# ---------------------------------------------------------------------------

CHECKED_TEMPLATE = """## Checked — to be filled in by a human

plainaudit generates this skeleton with every field blank. It never checks a
box for you. `did_not_check` must name at least one thing you did not look
at: placeholder text like `todo`, `none` or `n/a` is rejected by `--check-note`.
Run `python3 plainaudit.py <dir> --check-note CHECKED.md` to check your note.

- **reviewer**:
- **reviewed_on**:
- **looked_at**:
- **commands_run**:
- **did_not_check**:
- **limits**: Review aid. Not a security verdict. A clean packet is not a review.
- **willing_to_tag**: (yes / no / undecided — your call, the tool has no opinion)
"""

NOTE_FIELD_RE = re.compile(r"^[-*]\s*\*\*([A-Za-z_]+)\*\*\s*:(.*)$")
NOTE_PLACEHOLDERS = {"todo", "none", "n/a", "na", "tbd", "-", "", "nil", "null"}


def check_note_text(text):
    """Return None if the note passes, else a rejection message.

    This is a boundary check, not sincerity detection: it rejects a note
    whose did_not_check field is missing, empty, or placeholder text.
    A person can still write a bad note that passes; the tool's job is to
    make an empty boundary slightly harder, not to judge prose.
    """
    fields = {}
    for line in text.splitlines():
        m = NOTE_FIELD_RE.match(line.strip())
        if m:
            fields[m.group(1).lower()] = m.group(2).strip()
    if "did_not_check" not in fields:
        return "note has no **did_not_check** field"
    val = fields["did_not_check"].strip().strip("*_`'\"").strip().lower()
    if val in NOTE_PLACEHOLDERS:
        return ("did_not_check is placeholder text (%r); "
                "name what you did not check" % val)
    if "limits" not in fields or not fields["limits"].strip():
        return "note is missing a filled **limits** field"
    return None


def check_note(path):
    """Load and check a CHECKED.md note file. Returns (ok, message)."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            text = f.read()
    except OSError as e:
        return None, "cannot read note %s: %s" % (path, e)
    problem = check_note_text(text)
    if problem:
        return False, problem
    return True, "note passes the boundary check (this is not a review verdict)"


# ---------------------------------------------------------------------------
# Packet rendering
# ---------------------------------------------------------------------------

def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).strftime(
        "%Y-%m-%d %H:%M:%SZ")


def git_revision(root):
    """Optional git rev-parse HEAD. Argument list, never a shell string."""
    try:
        r = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"],
                           capture_output=True, text=True, timeout=10)
        if r.returncode == 0:
            return r.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def human_bytes(n):
    for unit in ("B", "KiB", "MiB", "GiB"):
        if n < 1024 or unit == "GiB":
            return "%.1f %s" % (n, unit) if unit != "B" else "%d B" % n
        n /= 1024.0


def build_packet(root, max_files, max_bytes):
    """Return (packet_text, stats). Never raises for content problems."""
    root = os.path.abspath(root)
    rules = load_gitignore_rules(root)
    entries, stats = walk_tree(root, rules, max_files, max_bytes)

    findings = []
    total_cap_hit = False
    files_scan_cap = {}
    imports = {}   # module -> set of rel paths
    ext_imports = set()
    dep_files = []
    all_names = {e["rel"].replace(os.sep, "/") for e in entries}

    for e in entries:
        if e["kind"] != "file":
            continue
        if e["rel"] in DEP_FILES:
            locks = [l for l in LOCK_FOR.get(e["rel"], ()) if l in all_names]
            dep_files.append((e["rel"], locks))
        try:
            with open(e["abs"], "r", encoding="utf-8", errors="replace") as f:
                text = f.read()
        except OSError:
            continue
        if e["rel"].endswith(".py"):
            for mod in imports_of(text):
                imports.setdefault(mod, set()).add(e["rel"])
                if not is_stdlib_name(mod):
                    ext_imports.add(mod)
        file_findings, cap = scan_file(e["abs"])
        if cap:
            files_scan_cap[e["rel"]] = PER_FILE_FINDINGS_CAP
        for fnd in file_findings:
            if len(findings) >= TOTAL_FINDINGS_CAP:
                total_cap_hit = True
                break
            findings.append((e["rel"],) + fnd)
        if total_cap_hit:
            break

    # ---- render ----
    L = []
    L.append("# AUDIT_PACKET.md")
    L.append("")
    L.append("> **Review aid. Not a security verdict.** Matching nothing does")
    L.append("> not mean the tree is safe. A clean packet is not a review.")
    L.append("")
    L.append("- Tree reviewed: `%s`" % root)
    L.append("- Generated (UTC): %s" % utc_now())
    L.append("- plainaudit version: %s" % VERSION)
    rev = git_revision(root)
    L.append("- Git revision: %s" % (rev if rev else "revision unknown"))
    L.append("")
    L.append("## Summary")
    L.append("")
    L.append("| | |")
    L.append("|---|---|")
    L.append("| Files considered (hashed + scanned) | %d |" % stats["files_considered"])
    L.append("| Bytes hashed | %s |" % human_bytes(stats["bytes_hashed"]))
    L.append("| Binary-looking files skipped (listed below) | %d |" % stats["skipped_binary"])
    L.append("| Files ignored by .gitignore-lite | %d |" % stats["skipped_ignored"])
    L.append("| Hidden files skipped | %d |" % stats["skipped_hidden"])
    L.append("| Findings (informational) | %d |" % len(findings))
    L.append("")
    if stats["hit_file_cap"]:
        L.append("**File cap hit** (--max-files %d): the walk stopped early; "
                 "this packet is incomplete." % max_files)
        L.append("")
    if stats["hit_byte_cap"]:
        L.append("**Byte cap hit** (--max-bytes %d): the walk stopped early; "
                 "this packet is incomplete." % max_bytes)
        L.append("")
    L.append("Skip policy (not hidden): skip dirs = %s; hidden dirs and dotfiles "
             "skipped; binary = NUL byte in first %d bytes; .gitignore-lite = "
             "top-level .gitignore, simple patterns only (no negation, no nesting)."
             % (", ".join(SKIP_DIR_NAMES), BINARY_SNIFF_BYTES))
    L.append("")

    # ---- file inventory ----
    L.append("## File inventory")
    L.append("")
    L.append("| Path | Size | sha256 |")
    L.append("|---|---|---|")
    for e in entries:
        if e["kind"] == "file":
            try:
                digest = sha256_of(e["abs"])
            except OSError:
                digest = "unreadable"
            L.append("| `%s` | %d | `%s` |" % (e["rel"], e["size"], digest))
        elif e["kind"] == "binary":
            L.append("| `%s` | — | *skipped: binary-looking* |" % e["rel"])
        elif e["kind"] == "ignored":
            L.append("| `%s` | — | *skipped: .gitignore* |" % e["rel"])
        else:
            L.append("| `%s` | — | *skipped: hidden* |" % e["rel"])
    if stats["skipped_dirs"]:
        L.append("")
        L.append("Directories skipped (contents not listed): " +
                 ", ".join("`%s`" % d for d in stats["skipped_dirs"]))
    L.append("")

    # ---- findings ----
    L.append("## Findings (informational — NOT a security gate)")
    L.append("")
    L.append("Patterns are a small, readable list (see README). They scan lines; "
             "they do not parse languages. Presence is a prompt to look, not a "
             "defect.")
    L.append("")
    if findings:
        L.append("| File | Line | Pattern | Why | Text |")
        L.append("|---|---|---|---|---|")
        for rel, lineno, name, reason, text in findings:
            L.append("| `%s` | %s | `%s` | %s | `%s` |"
                     % (rel, lineno, name, reason, text.replace("|", "\\|")))
        for rel in sorted(files_scan_cap):
            L.append("")
            L.append("*Per-file cap (%d findings) hit in `%s`; more lines were "
                     "not quoted.*" % (PER_FILE_FINDINGS_CAP, rel))
        if total_cap_hit:
            L.append("")
            L.append("*Total findings cap (%d) hit; the packet is truncated.*"
                     % TOTAL_FINDINGS_CAP)
    else:
        L.append("No lines matched the pattern list. This is **not** a "
                 "statement that the tree is safe.")
    L.append("")

    # ---- import table ----
    L.append("## Import table (heuristic)")
    L.append("")
    L.append("Top-level module names imported from `.py` files, split by a "
             "literal stdlib-name list. External-looking names are a prompt "
             "to check declared dependencies, not a verdict.")
    L.append("")
    if imports:
        L.append("| Module | Stdlib? | Imported in |")
        L.append("|---|---|---|")
        for mod in sorted(imports):
            tag = "yes" if is_stdlib_name(mod) else "**external?**"
            files_str = ", ".join("`%s`" % p for p in sorted(imports[mod]))
            L.append("| `%s` | %s | %s |" % (mod, tag, files_str))
    else:
        L.append("No Python imports found.")
    L.append("")

    # ---- dependency files ----
    L.append("## Dependency files (presence only)")
    L.append("")
    if dep_files:
        for name, locks in dep_files:
            if locks:
                L.append("- `%s` — lockfile seen: %s"
                         % (name, ", ".join("`%s`" % l for l in locks)))
            else:
                L.append("- `%s` — **no lockfile seen beside it**" % name)
    else:
        L.append("None seen.")
    L.append("")
    L.append("Presence is reported only. plainaudit does not resolve, "
             "download, or recommend anything.")
    L.append("")

    # ---- checklist ----
    L.append(CHECKED_TEMPLATE)
    return "\n".join(L) + "\n", stats


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

EXIT_OK, EXIT_USAGE, EXIT_IO = 0, 2, 3


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="plainaudit",
        description="Build a markdown review packet for a directory tree. "
                    "Review aid. Not a security verdict.")
    parser.add_argument("directory", nargs="?", default=".",
                        help="directory to review (default: current directory)")
    parser.add_argument("-o", "--output", default="AUDIT_PACKET.md",
                        metavar="FILE", help="output packet path "
                        "(default: AUDIT_PACKET.md beside the invocation)")
    parser.add_argument("--max-files", type=int, default=DEFAULT_MAX_FILES,
                        metavar="N", help="stop the walk after N files "
                        "(default %d)" % DEFAULT_MAX_FILES)
    parser.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES,
                        metavar="N", help="stop the walk after N total bytes "
                        "(default %d)" % DEFAULT_MAX_BYTES)
    parser.add_argument("--force", action="store_true",
                        help="overwrite an existing output file (a packet may "
                             "hold human notes; never silently overwrite it)")
    parser.add_argument("--check-note", metavar="FILE",
                        help="check a CHECKED.md note instead of writing a "
                             "packet; rejects a did_not_check field that is "
                             "placeholder text (todo/none/n/a)")
    parser.add_argument("--version", action="version",
                        version="plainaudit " + VERSION)
    args = parser.parse_args(argv)

    if args.check_note:
        ok, msg = check_note(args.check_note)
        if ok is None:
            print("plainaudit: %s" % msg, file=sys.stderr)
            return EXIT_IO
        if not ok:
            print("plainaudit: check-note rejected: %s" % msg, file=sys.stderr)
            return EXIT_USAGE
        print("plainaudit: %s" % msg)
        return EXIT_OK

    if args.max_files < 1 or args.max_bytes < 1:
        print("plainaudit: --max-files/--max-bytes must be >= 1",
              file=sys.stderr)
        return EXIT_USAGE

    if not os.path.isdir(args.directory):
        print("plainaudit: not a readable directory: %s" % args.directory,
              file=sys.stderr)
        return EXIT_IO

    if os.path.exists(args.output) and not args.force:
        print("plainaudit: output exists (a packet may hold human notes): %s; "
              "pass --force to overwrite" % args.output, file=sys.stderr)
        return EXIT_USAGE

    try:
        packet, _stats = build_packet(args.directory,
                                      args.max_files, args.max_bytes)
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(packet)
    except OSError as e:
        print("plainaudit: IO error: %s" % e, file=sys.stderr)
        return EXIT_IO

    print("plainaudit: wrote %s (review aid, not a security verdict; "
          "fill in the CHECKED section yourself)" % args.output)
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
