#!/usr/bin/env python3
# Assisted-by: AI-drafted (Hermes agent) per the repo AI policy;
# content is self-reported and pending human review.
"""Tests for plainaudit. stdlib unittest only, offline."""

import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import plainaudit  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="plainaudit-test-")
        self.out = os.path.join(self.tmp, "AUDIT_PACKET.md")
        self.tree = os.path.join(self.tmp, "tree")
        os.makedirs(self.tree)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_cli(self, *argv):
        return plainaudit.main(list(argv))

    def packet(self):
        with open(self.out, encoding="utf-8") as f:
            return f.read()


class FindingsTest(Base):
    def test_quotes_os_system_line_and_names_pattern(self):
        with open(os.path.join(self.tree, "app.py"), "w") as f:
            f.write("import os\nos.system('ls ' + user_input)\n")
        self.assertEqual(self.run_cli(self.tree, "-o", self.out), 0)
        text = self.packet()
        self.assertIn("os.system('ls ' + user_input)", text)
        self.assertIn("process_exec_os_system", text)
        self.assertIn("app.py", text)
        # exit code 0 even with findings: findings are informational
        self.assertIn("Review aid. Not a security verdict.", text)

    def test_prose_mention_of_eval_does_not_match(self):
        # The pattern requires a call-like shape; a sentence that merely
        # says "eval" must not be flagged.
        with open(os.path.join(self.tree, "notes.py"), "w") as f:
            f.write("# this file explains why eval is risky in a sentence\n"
                    "print('we discuss eval and exec in prose here')\n")
        self.assertEqual(self.run_cli(self.tree, "-o", self.out), 0)
        self.assertNotIn("dynamic_eval_eval", self.packet())

    def test_secret_looking_file_is_flagged(self):
        with open(os.path.join(self.tree, "creds.py"), "w") as f:
            f.write('api_key = "sk-live-abcdefgh12345678"\n'
                    'aws_id = "AKIAIOSFODNN7EXAMPLE"\n')
        self.assertEqual(self.run_cli(self.tree, "-o", self.out), 0)
        text = self.packet()
        self.assertIn("secret_generic_api_key", text)
        self.assertIn("secret_aws_key", text)

    def test_each_pattern_has_positive_and_negative(self):
        positive = {
            "process_exec_os_system": "os.system('x')",
            "process_exec_subprocess_shell":
                "subprocess.run(cmd, shell=True)",
            "process_exec_os_popen": "os.popen('x')",
            "process_spawn": "os.execv('/bin/ls', ['ls'])",
            "dynamic_eval_eval": "eval(expr)",
            "dynamic_eval_exec": "exec(code)",
            "dynamic_eval_pickle": "pickle.load(f)",
            "dynamic_eval_yaml": "yaml.load(data)",
            "eval_lang_neutral": "curl https://x | sh",
            "net_socket": "socket.socket(socket.AF_INET)",
            "net_urlopen": "urlopen(req)",
            "net_http_client":
                "http.client.HTTPConnection(host)",
            "net_requests": "requests.get(url)",
            "secret_aws_key": "AKIAIOSFODNN7EXAMPLE",
            "secret_aws_prefix": 'aws_access_key_id = "AKIAQWERTYUIOPASDFGH"',
            "secret_github_token": "ghp_" + "a" * 30,
            "secret_generic_api_key": 'api_key = "literalvalue123"',
            "secret_private_key_block": "-----BEGIN RSA PRIVATE KEY-----",
        }
        negative = {
            "process_exec_os_system": "# os.systemic is a different word",
            "process_exec_subprocess_shell": "subprocess.run(cmd, shell=False)",
            "process_exec_os_popen": "# the os.popenup function name",
            "process_spawn": "# os.execute it in prose",
            "dynamic_eval_eval": "# a sentence about eval follows: eval",
            "dynamic_eval_exec": "# we discuss exec in prose",
            "dynamic_eval_pickle": "pickletools.dis(data)",
            "dynamic_eval_yaml": "yaml.load(data, Loader=yaml.SafeLoader)",
            "eval_lang_neutral": "curl https://x -o f.sh",
            "net_socket": "# socket.socketfactory in prose",
            "net_urlopen": "# urlopen discussed in a comment only",
            "net_http_client": "# http.client.HTTPConnectionless prose",
            "net_requests": "# requests.getting data is not a call",
            "secret_aws_key": "AKIA12345 too short for the shape",
            "secret_aws_prefix": 'aws_access_key_id = os.environ["AKIA_KEY"]',
            "secret_github_token": "ghp_short",
            "secret_generic_api_key": 'api_key = os.environ["KEY"]',
            "secret_private_key_block": "-----BEGIN CERTIFICATE-----",
        }
        for name, sample in positive.items():
            rx = next(r for n, _why, r in plainaudit.PATTERNS if n == name)
            self.assertTrue(rx.search(sample),
                            "positive fixture must match %s" % name)
        for name, sample in negative.items():
            rx = next(r for n, _why, r in plainaudit.PATTERNS if n == name)
            self.assertIsNone(rx.search(sample),
                              "negative fixture must NOT match %s" % name)


class InventoryTest(Base):
    def test_binary_file_listed_as_skipped(self):
        with open(os.path.join(self.tree, "blob.bin"), "wb") as f:
            f.write(b"ok\x00binary")
        with open(os.path.join(self.tree, "main.py"), "w") as f:
            f.write("print(1)\n")
        self.assertEqual(self.run_cli(self.tree, "-o", self.out), 0)
        text = self.packet()
        self.assertIn("blob.bin", text)
        self.assertIn("binary-looking", text)
        self.assertNotIn("`blob.bin` | 9 |", text)  # not hashed as text file

    def test_gitignore_and_hidden_dirs_skipped_and_listed(self):
        os.makedirs(os.path.join(self.tree, "node_modules", "dep"))
        with open(os.path.join(self.tree, "node_modules", "dep", "a.py"), "w") as f:
            f.write("eval(x)\n")
        os.makedirs(os.path.join(self.tree, ".hidden"))
        with open(os.path.join(self.tree, ".hidden", "s.py"), "w") as f:
            f.write("eval(y)\n")
        with open(os.path.join(self.tree, "ignored.py"), "w") as f:
            f.write("eval(z)\n")
        with open(os.path.join(self.tree, ".gitignore"), "w") as f:
            f.write("ignored.py\n*.log\nbuild/\n")
        with open(os.path.join(self.tree, "gen.log"), "w") as f:
            f.write("eval(w)\n")
        self.assertEqual(self.run_cli(self.tree, "-o", self.out), 0)
        text = self.packet()
        self.assertIn("node_modules", text)          # skip policy is printed
        self.assertNotIn("eval(x)", text)            # not scanned
        self.assertNotIn("eval(y)", text)            # hidden dir not scanned
        self.assertIn("*skipped: .gitignore*", text)
        self.assertIn("gen.log", text)
        self.assertIn(".gitignore", text)            # hidden file, listed

    def test_gitignore_star_glob(self):
        with open(os.path.join(self.tree, ".gitignore"), "w") as f:
            f.write("*.log\n")
        self.assertTrue(plainaudit.gitignore_match("a/b/gen.log",
                       [("*.log", False)]))
        self.assertFalse(plainaudit.gitignore_match("a/b/gen.py",
                        [("*.log", False)]))

    def test_max_files_cap_stops_walk_and_says_so(self):
        for i in range(5):
            with open(os.path.join(self.tree, "f%d.py" % i), "w") as f:
                f.write("x = %d\n" % i)
        self.assertEqual(
            self.run_cli(self.tree, "-o", self.out, "--max-files", "3"), 0)
        self.assertIn("File cap hit", self.packet())

    def test_max_bytes_cap_stops_walk(self):
        with open(os.path.join(self.tree, "big.py"), "w") as f:
            f.write("x = 1\n" * 10000)   # ~60 KB
        with open(os.path.join(self.tree, "small.py"), "w") as f:
            f.write("eval('1')\n")
        self.assertEqual(
            self.run_cli(self.tree, "-o", self.out, "--max-bytes", "1000"), 0)
        text = self.packet()
        self.assertIn("Byte cap hit", text)
        self.assertNotIn("eval('1')", text)  # small.py never reached

    def test_import_table_splits_stdlib_and_external(self):
        with open(os.path.join(self.tree, "app.py"), "w") as f:
            f.write("import os\nimport requests\nfrom pathlib import Path\n")
        self.assertEqual(self.run_cli(self.tree, "-o", self.out), 0)
        text = self.packet()
        self.assertRegex(text, r"\|\s*`requests`\s*\|\s*\*\*external\?\*\*")
        self.assertRegex(text, r"\|\s*`os`\s*\|\s*yes\s*\|")

    def test_dependency_file_presence_and_missing_lockfile(self):
        with open(os.path.join(self.tree, "requirements.txt"), "w") as f:
            f.write("flask\n")
        self.assertEqual(self.run_cli(self.tree, "-o", self.out), 0)
        self.assertIn("no lockfile seen beside it", self.packet())


class PacketBehaviorTest(Base):
    def test_refuses_to_overwrite_without_force(self):
        with open(os.path.join(self.tree, "a.py"), "w") as f:
            f.write("os.system('ls')\n")
        self.assertEqual(self.run_cli(self.tree, "-o", self.out), 0)
        with open(self.out, "w") as f:
            f.write("HUMAN NOTES — DO NOT LOSE\n")
        self.assertEqual(self.run_cli(self.tree, "-o", self.out), 2)
        with open(self.out, encoding="utf-8") as f:
            self.assertIn("HUMAN NOTES", f.read())
        self.assertEqual(self.run_cli(self.tree, "-o", self.out, "--force"), 0)
        self.assertNotIn("HUMAN NOTES", self.packet())

    def test_checked_skeleton_is_blank_and_present(self):
        self.assertEqual(self.run_cli(self.tree, "-o", self.out), 0)
        text = self.packet()
        self.assertIn("## Checked", text)
        m = re.search(r"\*\*did_not_check\*\*:(.*)", text)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1).strip(), "")
        self.assertIn("did_not_check", text)

    def test_running_creates_only_requested_output(self):
        self.assertEqual(self.run_cli(self.tree, "-o", self.out), 0)
        leftovers = [n for n in os.listdir(self.tree)]
        self.assertEqual(leftovers, [], "tree must not be modified")

    def test_exit_codes(self):
        self.assertEqual(self.run_cli(os.path.join(self.tmp, "nope")), 3)
        self.assertEqual(self.run_cli(self.tree, "--max-files", "0"), 2)
        # version subcommand argparse exit is SystemExit(0) — not tested here


class CheckNoteTest(Base):
    def note(self, did_not_check):
        path = os.path.join(self.tmp, "CHECKED.md")
        with open(path, "w") as f:
            f.write(plainaudit.CHECKED_TEMPLATE)
            f.write("\n- **reviewer**: someone\n")
            if did_not_check is not None:
                f.write("- **did_not_check**: %s\n" % did_not_check)
        return path

    def test_placeholder_did_not_check_is_rejected(self):
        for bad in ("todo", "TODO", "none", "n/a", "", "-"):
            problem = plainaudit.check_note_text(
                plainaudit.CHECKED_TEMPLATE + "\n- **did_not_check**: %s\n" % bad)
            self.assertTrue(problem, "placeholder %r must be rejected" % bad)
        self.assertEqual(self.run_cli("--check-note",
                                      self.note("todo")), 2)

    def test_real_did_not_check_is_accepted(self):
        path = self.note("the vendored JS bundle and the CI workflow")
        self.assertEqual(self.run_cli("--check-note", path), 0)

    def test_missing_did_not_check_is_rejected(self):
        path = os.path.join(self.tmp, "CHECKED.md")
        with open(path, "w") as f:
            f.write("- **reviewer**: someone\n")
        self.assertEqual(self.run_cli("--check-note", path), 2)

    def test_unreadable_note_is_io_error(self):
        self.assertEqual(self.run_cli("--check-note",
                                      os.path.join(self.tmp, "absent.md")), 3)


class HonestyGuardsTest(Base):
    def test_source_does_not_import_a_network_stack(self):
        with open(plainaudit.__file__, encoding="utf-8") as f:
            src = f.read()
        forbidden = ("urllib", "http", "socket", "requests", "ftplib",
                     "smtplib", "telnetlib", "xmlrpc", "asyncio")
        imports = set(plainaudit.imports_of(src))
        hits = imports & set(forbidden)
        self.assertEqual(hits, set(),
                         "plainaudit must not import a network stack: %s" % hits)
        # development check, not a proof: a determined editor could hide it

    def test_git_revision_uses_argument_list_only(self):
        with open(plainaudit.__file__, encoding="utf-8") as f:
            src = f.read()
        # no actual subprocess call in the source may use shell=True
        self.assertIsNone(re.search(r"subprocess\.\w+\([^)]*shell\s*=\s*True",
                                    src))
        self.assertIn('["git", "-C", str(root), "rev-parse", "HEAD"]', src)


class EndToEndCLITest(Base):
    def test_subprocess_invocation_exit_0_with_findings(self):
        with open(os.path.join(self.tree, "a.py"), "w") as f:
            f.write("os.system('rm -rf /')\n")
        proc = subprocess.run(
            [sys.executable, os.path.join(os.path.dirname(
                os.path.abspath(__file__)), "plainaudit.py"),
             self.tree, "-o", self.out],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("os.system", self.packet())


if __name__ == "__main__":
    unittest.main()
