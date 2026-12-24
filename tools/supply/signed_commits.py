#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Every commit in BASE..HEAD is SSH-signed by a key in the allowed-signers file
(RM0-05; SCM-001; IMP-RM0-001; 28 §4).

Each commit, merges included, needs an SSH signature, `git verify-commit` success and
`%G?` = G. The allowed-signers file is read from BASE, so a change cannot enrol its own key.
By default only FIDO2 (sk-*) key types are accepted and cert-authority lines are refused.
A signers line must be `principals [options] keytype key [comment]`, with unquoted principals
and only namespaces=, valid-after= and valid-before= options; any other form is refused.
The key type is not proof of a hardware key: no attestation is checked, and neither is the
touch or PIN flag of a signature.
Global and system git config, replace refs and grafts are ignored.

Not covered: OpenPGP signatures (rejected), release tags (SCM-002), a match between the
signing key and the commit author (git does not check it), and commit dates, which the
signer chooses, so valid-before/valid-after do not stop backdating.

In CI, run the copy of this script that exists at BASE.

Usage: python3 tools/supply/signed_commits.py BASE [HEAD] [--repo DIR]
           [--signers-path security/allowed_signers] [--allow-software-keys]
"""
import argparse
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from common import CannotCheck, run  # noqa: E402

SIGNERS_PATH = "security/allowed_signers"
HARDWARE_KEYS = ("sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com")
SOFTWARE_KEYS = ("ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
                 "ecdsa-sha2-nistp521")
SSH_HEADER = b"-----BEGIN SSH SIGNATURE-----"
# A strict subset of the ssh-keygen allowed-signers format. ssh-keygen lets a quote open
# anywhere in a token, so an approximate tokeniser here can see another key type than it does.
OPTION = r'(?:namespaces|valid-after|valid-before)="[A-Za-z0-9_.*?!,@+-]*"'
SIGNERS_LINE = re.compile(
    rf"[ \t]*[A-Za-z0-9_.@*?!,+-]+[ \t]+(?:{OPTION}(?:,{OPTION})*[ \t]+)?"
    r"(?P<type>[A-Za-z0-9@.-]+)[ \t]+[A-Za-z0-9+/]+={0,2}(?:[ \t][^\x00\r]*)?\r?")


class Git:
    def __init__(self, repo):
        if not (shutil.which("git") and shutil.which("ssh-keygen")):
            raise CannotCheck("git and ssh-keygen are required")
        self.repo = repo
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
                        GIT_NO_REPLACE_OBJECTS="1", GIT_GRAFT_FILE=os.devnull, LC_ALL="C")

    def call(self, *args, config=()):
        options = [x for item in config for x in ("-c", item)]
        return subprocess.run(["git", "-C", str(self.repo), *options, *args],
                              env=self.env, capture_output=True, timeout=120, check=False)

    def out(self, *args, config=()):
        done = self.call(*args, config=config)
        if done.returncode != 0:
            raise CannotCheck(f"git {args[0]}: {done.stderr.decode(errors='replace').strip()}")
        return done.stdout

    def commit(self, rev):
        return self.out("rev-parse", "--verify", "--quiet", "--end-of-options",
                        f"{rev}^{{commit}}").decode().strip()


def check_signers(text, software):
    """Refuse a signers file with no keys, a CA line or a key type that is not accepted."""
    accepted = HARDWARE_KEYS + (SOFTWARE_KEYS if software else ())
    count = 0
    for number, line in enumerate(text.split("\n"), 1):
        if not line.strip(" \t\r") or line.lstrip(" \t").startswith("#"):  # as ssh-keygen reads it
            continue
        where = f"allowed signers line {number}"
        entry = SIGNERS_LINE.fullmatch(line)
        if not entry:
            raise CannotCheck(f"{where}: expected '<principals> [options] <keytype> <key>', unquoted "
                              "principals, and no option but namespaces, valid-after, valid-before "
                              "(cert-authority is not accepted)")
        if entry["type"] not in accepted:
            raise CannotCheck(f"{where}: key type {entry['type']!r} is not accepted (SCM-001 requires "
                              "hardware-backed keys)")
        count += 1
    if not count:
        raise CannotCheck("allowed signers file lists no key")
    return count


def signature_problem(git, sha, config):
    """None for a good commit, else why it is refused."""
    header = git.out("cat-file", "commit", sha).split(b"\n\n")[0].split(b"\n")
    signatures = [x.split(b" ", 1)[1] for x in header
                  if x.startswith((b"gpgsig ", b"gpgsig-sha256 "))]
    if not signatures:
        return "not signed"
    if len(signatures) != 1 or signatures[0] != SSH_HEADER:
        return "not a single SSH signature"
    status = git.out("log", "-1", "--no-show-signature", "--format=%G?", sha, config=config)
    status = status.decode().strip()
    if git.call("verify-commit", sha, config=config).returncode != 0 or status != "G":
        return f"signature not from an allowed signer or invalid (%G? = {status})"
    return None


def check(repo, base, head, signers_path=SIGNERS_PATH, software=False):
    git = Git(repo)
    if git.out("rev-parse", "--is-shallow-repository").strip() != b"false":
        raise CannotCheck("shallow clone: the commit range may be incomplete")
    base, head = git.commit(base), git.commit(head)
    entry = git.out("ls-tree", "--full-tree", base, "--", signers_path).split()
    if not entry or entry[0] != b"100644":
        raise CannotCheck(f"{signers_path} is not a regular file at base {base[:12]}")
    data = git.out("cat-file", "blob", entry[2].decode())
    keys = check_signers(data.decode("utf-8"), software)
    commits = git.out("rev-list", f"{base}..{head}").decode().split()
    if not commits:
        raise CannotCheck("no commits in the range")
    with tempfile.TemporaryDirectory() as tmp:
        signers = pathlib.Path(tmp) / "allowed_signers"
        signers.write_bytes(data)
        config = ("gpg.format=ssh", "gpg.ssh.program=ssh-keygen", "gpg.minTrustLevel=fully",
                  f"gpg.ssh.allowedSignersFile={signers}")
        violations = [f"{sha}: {problem}" for sha in commits
                      if (problem := signature_problem(git, sha, config))]
    notes = ["WARNING: software keys accepted (--allow-software-keys)"] if software else []
    return violations, notes, f"{len(commits)} commit(s) checked against {keys} allowed key line(s)"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("base")
    ap.add_argument("head", nargs="?", default="HEAD")
    ap.add_argument("--repo", type=pathlib.Path, default=pathlib.Path("."))
    ap.add_argument("--signers-path", default=SIGNERS_PATH, help="path inside BASE")
    ap.add_argument("--allow-software-keys", action="store_true", help="for drills with test keys")
    args = ap.parse_args(argv)
    return run("signed-commits", lambda: check(
        args.repo, args.base, args.head, args.signers_path, args.allow_software_keys))


if __name__ == "__main__":
    sys.exit(main())
