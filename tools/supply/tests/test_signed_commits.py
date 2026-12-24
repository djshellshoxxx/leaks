#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""signed_commits.py against real git repositories.

Throwaway ed25519 keys are generated in a temporary directory at test time. Needs git and
ssh-keygen; without them these tests fail, they do not skip.
"""
import contextlib
import io
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import signed_commits  # noqa: E402

ENV = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
ENV.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
           GIT_AUTHOR_NAME="Test", GIT_AUTHOR_EMAIL="test@example.invalid",
           GIT_COMMITTER_NAME="Test", GIT_COMMITTER_EMAIL="test@example.invalid")


class SignedCommits(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.keys = pathlib.Path(tmp.name)
        for name in ("listed", "stranger"):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", cls.keys / name],
                           check=True, env=ENV)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = pathlib.Path(tmp.name) / "repo"
        self.repo.mkdir()
        self.git("init", "-q", "-b", "main")
        self.signers = self.line("listed")
        self.write("security/allowed_signers", self.signers)
        self.git("add", "security")
        self.base = self.commit("base", key=None)

    def line(self, name):
        kind, key = (self.keys / f"{name}.pub").read_text().split()[:2]
        return f"test@example.invalid {kind} {key}\n"

    def git(self, *args, stdin=None):
        return subprocess.run(["git", "-C", str(self.repo), *args], env=ENV, check=True,
                              input=stdin, capture_output=True).stdout.decode().strip()

    def write(self, rel, text):
        path = self.repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def commit(self, message, key="listed", verb=("commit", "--allow-empty")):
        sign = ["-S"] if key else ["--no-gpg-sign"]
        config = ["-c", "gpg.format=ssh", "-c", f"user.signingkey={self.keys / key}"] if key else []
        self.git(*config, *verb, "-q" if verb[0] == "commit" else "--no-ff", *sign, "-m", message)
        return self.git("rev-parse", "HEAD")

    def check(self, *extra, base=None, software=True):
        out, err = io.StringIO(), io.StringIO()
        flags = ["--allow-software-keys"] if software else []
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = signed_commits.main([base or self.base, "--repo", str(self.repo), *flags, *extra])
        return code, out.getvalue() + err.getvalue()

    def test_signed_by_a_listed_key_passes(self):
        self.commit("one")
        self.commit("two")
        code, text = self.check()
        self.assertEqual(code, 0, text)
        self.assertIn("2 commit(s) checked", text)

    def test_seeded_unsigned_commit_fails(self):
        bad = self.commit("unsigned", key=None)
        self.commit("signed on top")
        code, text = self.check()
        self.assertEqual(code, 1, text)
        self.assertIn(f"{bad}: not signed", text)

    def test_seeded_unknown_key_fails(self):
        self.commit("stranger", key="stranger")
        code, text = self.check()
        self.assertEqual(code, 1, text)
        self.assertIn("not from an allowed signer", text)

    def test_a_change_cannot_enrol_its_own_key(self):
        self.write("security/allowed_signers", self.signers + self.line("stranger"))
        self.git("add", "security")
        self.commit("enrol", key="stranger")
        self.assertEqual(self.check()[0], 1)

    def test_altered_commit_fails(self):
        sha = self.commit("original")
        raw = self.git("cat-file", "commit", sha) + "\n"
        forged = self.git("hash-object", "-t", "commit", "-w", "--stdin",
                          stdin=raw.replace("\noriginal\n", "\naltered\n").encode())
        self.git("reset", "-q", "--soft", forged)
        self.assertEqual(self.check()[0], 1)

    def test_openpgp_signature_is_refused(self):
        tree = self.git("rev-parse", "HEAD^{tree}")
        who = "Test <test@example.invalid> 1700000000 +0000"
        raw = (f"tree {tree}\nparent {self.base}\nauthor {who}\ncommitter {who}\n"
               "gpgsig -----BEGIN PGP SIGNATURE-----\n AAAA\n -----END PGP SIGNATURE-----\n\nx\n")
        sha = self.git("hash-object", "-t", "commit", "-w", "--stdin", stdin=raw.encode())
        self.git("reset", "-q", "--soft", sha)
        code, text = self.check()
        self.assertEqual(code, 1, text)
        self.assertIn("not a single SSH signature", text)

    def test_unsigned_merge_fails(self):
        self.git("checkout", "-q", "-b", "side")
        self.commit("side")
        self.git("checkout", "-q", "main")
        self.commit("main")
        self.commit("merge", key=None, verb=("merge", "side"))
        code, text = self.check()
        self.assertEqual(code, 1, text)
        self.assertIn("1 violation", text)

    def test_replace_ref_does_not_hide_an_unsigned_commit(self):
        bad = self.commit("unsigned", key=None)
        self.git("checkout", "-q", "-b", "other", self.base)
        good = self.commit("signed")
        self.git("checkout", "-q", "main")
        self.git("replace", bad, good)
        self.assertEqual(self.check()[0], 1)

    def test_repo_config_cannot_swap_the_verifier(self):
        self.commit("stranger", key="stranger")
        self.git("config", "gpg.ssh.program", "true")
        self.git("config", "gpg.ssh.allowedSignersFile", os.devnull)
        self.assertEqual(self.check()[0], 1)

    def test_software_keys_refused_by_default(self):
        self.commit("one")
        code, text = self.check(software=False)
        self.assertEqual(code, 2, text)
        self.assertIn("hardware-backed", text)

    def decoy_signers(self, keyname, decoy, extra=""):
        """Commit a signers line that hides a hardware key type inside a mid-token quote."""
        kind, key = (self.keys / f"{keyname}.pub").read_text().split()[:2]
        self.write("security/allowed_signers",
                   f'test@example.invalid namespaces="git,a {decoy} b"{extra} {kind} {key}\n')
        self.git("add", "security")
        return self.commit("signers", key=None)

    def test_seeded_quoted_decoy_does_not_admit_a_software_key(self):
        for decoy in signed_commits.HARDWARE_KEYS:
            base = self.decoy_signers("listed", decoy)
            self.commit("one")
            code, text = self.check(base=base, software=False)
            self.assertEqual(code, 2, text)

    def test_seeded_quoted_decoy_does_not_admit_a_certificate_authority(self):
        for name in ("ca", "holder"):
            if not (self.keys / name).exists():
                subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", self.keys / name],
                               check=True, env=ENV)
        subprocess.run(["ssh-keygen", "-q", "-s", self.keys / "ca", "-I", "drill", "-n",
                        "test@example.invalid", self.keys / "holder.pub"], check=True, env=ENV)
        for decoy in signed_commits.HARDWARE_KEYS:
            base = self.decoy_signers("ca", decoy, ",cert-authority")
            self.commit("certificate", key="holder-cert.pub")
            for software in (False, True):
                code, text = self.check(base=base, software=software)
                self.assertEqual(code, 2, text)

    def test_signers_syntax(self):
        ok = 'a@x namespaces="git" sk-ssh-ed25519@openssh.com AAAA comment\n# c\n'
        self.assertEqual(signed_commits.check_signers(ok, software=False), 1)
        dated = ('*@x namespaces="git",valid-after="20260101",valid-before="20270101Z" '
                 'sk-ecdsa-sha2-nistp256@openssh.com AAA= a "quoted" comment\r\n')
        self.assertEqual(signed_commits.check_signers(dated, software=False), 1)
        key = "sk-ssh-ed25519@openssh.com AAAA\n"
        for bad in ("", "# only\n", "a@x AAAA\n", f"a@x cert-authority {key}",
                    f'a@x CERT-AUTHORITY,namespaces="git" {key}', f'"a@x" {key}', f'a"@x" {key}',
                    f'a@x namespaces="git {key}', f'a@x name"spaces"="git" {key}',
                    f'a@x namespaces="git"cert-authority {key}', f"a@x\x0b{key}",
                    "a@x sk-ssh-ed25519@openssh.com AAAA\x00\n"):
            with self.assertRaises(signed_commits.CannotCheck, msg=bad):
                signed_commits.check_signers(bad, software=True)

    def test_cannot_check(self):
        self.assertEqual(self.check()[0], 2)  # empty range
        self.commit("one")
        self.assertEqual(self.check(base="no-such-rev")[0], 2)
        self.assertEqual(self.check("--signers-path", "absent")[0], 2)
        clone = self.repo.parent / "shallow"
        subprocess.run(["git", "clone", "-q", "--depth", "1", f"file://{self.repo}", clone],
                       check=True, env=ENV, capture_output=True)
        self.repo = clone
        self.assertEqual(self.check(base="HEAD")[0], 2)


if __name__ == "__main__":
    unittest.main()
