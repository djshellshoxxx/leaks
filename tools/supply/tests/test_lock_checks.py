#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Cooldown, crate-name, SBOM and build comparison checks, with seeded failures."""
import contextlib
import io
import json
import pathlib
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import compare_builds  # noqa: E402
import cooldown_check  # noqa: E402
import crate_names_check  # noqa: E402
import sbom_check  # noqa: E402

FIXTURES = HERE / "fixtures"
GOOD, BAD = FIXTURES / "good.lock", FIXTURES / "bad.lock"
PUBLISHED, ALLOW = FIXTURES / "published.txt", FIXTURES / "allow.txt"
NOW = "2026-12-24T00:00:00Z"
VENDORED = ('\n[[package]]\nname = "serde"\nversion = "1.0.0"\n')
ROOT = HERE.parents[2]


def call(module, *args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = module.main([str(a) for a in args])
    return code, out.getvalue() + err.getvalue()


class Temp(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name)

    def write(self, name, text):
        path = self.tmp / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def first_party(self, *names, version="0.1.0"):
        """A tree root whose crates/* carry `names`; the fixture locks' own crate is local-crate."""
        for name in names or ("local-crate",):
            self.write(f"root/crates/{name}/Cargo.toml",
                       f'[package]\nname = "{name}"\nversion = "{version}"\n')
        return self.tmp / "root"


class Cooldown(Temp):
    def cooldown(self, lock, *extra, published=PUBLISHED, now=NOW):
        return call(cooldown_check, "--lock", lock, "--published", published, "--now", now,
                    "--root", self.first_party(), *extra)

    def test_seeded_vendored_crate_without_a_source_fails(self):
        local = GOOD.read_text() + '\n[[package]]\nname = "vendored"\nversion = "1.0.0"\n'
        lock = self.write("v.lock", local)
        for extra in ((), ("--base-lock", GOOD)):
            code, text = self.cooldown(lock, *extra)
            self.assertEqual(code, 1, text)
            self.assertIn("vendored@1.0.0: no source and not a first-party crate", text)

    def test_old_enough_passes_including_exactly_14_days(self):
        code, text = self.cooldown(GOOD)
        self.assertEqual(code, 0, text)
        self.assertIn("2 registry package(s) checked (all), 1 local skipped", text)

    def test_one_second_under_14_days_fails(self):
        code, text = self.cooldown(GOOD, now="2026-12-23T23:59:59Z")
        self.assertEqual(code, 1, text)
        self.assertIn("serde_json@1.0.1", text)

    def test_seeded_young_version_and_git_source_fail(self):
        code, text = self.cooldown(BAD)
        self.assertEqual(code, 1, text)
        self.assertIn("serde@1.0.9: published 2026-12-21 00:00Z, younger than 14 days", text)
        self.assertIn("gitdep@0.1.0: source is not crates.io", text)

    def test_missing_time_fails(self):
        empty = self.write("p.txt", "# none\n")
        code, text = self.cooldown(GOOD, published=empty)
        self.assertEqual(code, 1, text)
        self.assertIn("serde@1.0.0: no publication time", text)

    def test_base_lock_limits_to_new_entries(self):
        code, text = self.cooldown(BAD, "--base-lock", GOOD)
        self.assertEqual(code, 1, text)
        self.assertIn("3 registry package(s) checked (new or changed", text)
        code, text = self.cooldown(GOOD, "--base-lock", GOOD)
        self.assertEqual(code, 0, text)
        self.assertIn("0 registry package(s)", text)

    def test_changed_checksum_counts_as_new(self):
        other = self.write("x.lock", GOOD.read_text().replace("a" * 64, "b" * 64))
        code, text = self.cooldown(other, "--base-lock", GOOD)
        self.assertIn("2 registry package(s) checked", text)
        self.assertEqual(code, 0, text)

    def test_security_fix_waives_and_unused_waiver_fails(self):
        code, text = self.cooldown(BAD, "--security-fix", "serde@1.0.9")
        self.assertIn("WAIVED (--security-fix): serde@1.0.9", text)
        self.assertNotIn("younger", text)
        code, text = self.cooldown(GOOD, "--security-fix", "serde@1.0.0")
        self.assertEqual(code, 1, text)

    def test_cannot_check(self):
        for bad in ("serde 1.0.0\n", "serde 1.0.0 yesterday\n",
                    "serde 1.0.0 2026-01-01T00:00:00Z\n" * 2):
            self.assertEqual(self.cooldown(GOOD, published=self.write("p.txt", bad))[0], 2)
        self.assertEqual(self.cooldown(GOOD, published=self.tmp / "absent")[0], 2)
        self.assertEqual(self.cooldown(self.write("e.lock", "version = 4\n"))[0], 2)
        self.assertEqual(self.cooldown(self.write("m.lock", "[[package\n"))[0], 2)


class CrateNames(Temp):
    def names(self, lock, allow=ALLOW):
        return call(crate_names_check, "--lock", lock, "--allow", allow, "--root", self.first_party())

    def test_seeded_vendored_crate_without_a_source_fails(self):
        for name, message in (("sedre", "no source and not a first-party crate"),
                              ("serde", "no source and not a first-party crate")):
            lock = self.write("v.lock", GOOD.read_text() + VENDORED.replace("serde", name)
                              .replace("1.0.0", "9.9.9"))
            code, text = self.names(lock)
            self.assertEqual(code, 1, text)
            self.assertIn(f"{name}@9.9.9: {message}", text)

    def test_first_party_name_shadowing_a_registry_name_fails(self):
        self.first_party("serde", version="9.9.9")
        lock = self.write("v.lock", GOOD.read_text() + VENDORED.replace("1.0.0", "9.9.9"))
        code, text = self.names(lock)
        self.assertEqual(code, 1, text)
        self.assertIn("serde@9.9.9: local crate has the name of an allow-listed registry crate", text)

    def test_first_party_name_at_another_version_fails(self):
        lock = self.write("v.lock", GOOD.read_text() +
                          '\n[[package]]\nname = "local-crate"\nversion = "9.9.9"\n')
        code, text = self.names(lock)
        self.assertEqual(code, 1, text)
        self.assertIn("local-crate@9.9.9: no source and not a first-party crate", text)
        code, text = call(cooldown_check, "--lock", lock, "--published", PUBLISHED, "--now", NOW,
                          "--root", self.first_party())
        self.assertEqual(code, 1, text)
        self.assertIn("local-crate@9.9.9: no source and not a first-party crate", text)

    def test_first_party_version_may_come_from_the_workspace_or_be_absent(self):
        root = self.tmp / "root"
        self.write("root/Cargo.toml", '[workspace.package]\nversion = "0.1.0"\n')
        self.write("root/crates/local-crate/Cargo.toml",
                   '[package]\nname = "local-crate"\nversion.workspace = true\n')
        self.write("root/crates/plain/Cargo.toml", '[package]\nname = "plain"\n')
        lock = self.write("v.lock", GOOD.read_text() +
                          '\n[[package]]\nname = "plain"\nversion = "0.0.0"\n')
        args = (crate_names_check, "--lock", lock, "--allow", ALLOW, "--root", root)
        code, text = call(*args)
        self.assertEqual(code, 0, text)
        self.write("root/Cargo.toml", "[workspace]\n")
        code, text = call(*args)
        self.assertEqual(code, 2, text)

    def test_no_first_party_crates_cannot_check(self):
        code, text = call(crate_names_check, "--lock", GOOD, "--allow", ALLOW, "--root", self.tmp)
        self.assertEqual(code, 2, text)

    def test_listed_names_pass(self):
        self.assertEqual(self.names(GOOD)[0], 0)

    def test_seeded_typosquat_fails(self):
        code, text = self.names(BAD)
        self.assertEqual(code, 1, text)
        self.assertIn("sedre@1.0.0: LOOKALIKE of serde", text)
        self.assertIn("gitdep@0.1.0: source is not crates.io", text)

    def test_lookalike_forms(self):
        allowed = {"serde_json", "tokio", "memchr", "rustls"}
        for name, like in (("serde-json", "serde_json"), ("t0ki0", "tokio"), ("rnemchr", "memchr"),
                           ("rust1s", "rustls"), ("tokoi", "tokio")):
            self.assertEqual(crate_names_check.lookalikes(name, allowed), [like], name)
        self.assertEqual(crate_names_check.lookalikes("anyhow", allowed), [])

    def test_cannot_check(self):
        for bad in ("# nothing\n", "serde\nserde\n", "two words\n"):
            self.assertEqual(self.names(GOOD, self.write("a", bad))[0], 2, bad)

    def test_committed_allow_list_covers_the_committed_lock(self):
        code, text = call(crate_names_check, "--lock", ROOT / "Cargo.lock")
        self.assertEqual(code, 0, text)


def component(name, version="1.0.0", sha="a" * 64, **extra):
    return {"type": "library", "name": name, "version": version,
            "purl": f"pkg:cargo/{name}@{version}", "hashes": [{"alg": "SHA-256", "content": sha}],
            **extra}


class Sbom(Temp):
    def bom(self, name, components, root=None, **extra):
        doc = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": components, **extra}
        if root:
            doc["metadata"] = {"component": root}
        return self.write(name, json.dumps(doc))

    def sbom(self, *boms, lock=GOOD):
        return call(sbom_check, "--lock", lock, *boms)

    def full(self):
        local = {"name": "local-crate", "purl": "pkg:cargo/local-crate@0.1.0?download_url=file://."}
        return local, [component("serde"), component("serde_json", "1.0.1")]

    def test_complete_passes_as_one_file_or_a_union(self):
        local, deps = self.full()
        self.assertEqual(self.sbom(self.bom("a.json", deps, local))[0], 0)
        a = self.bom("b.json", deps[:1], local)
        b = self.bom("c.json", [{"name": "group", "components": deps[1:]}])
        self.assertEqual(self.sbom(a, b)[0], 0)

    def test_seeded_missing_package_fails(self):
        local, deps = self.full()
        code, text = self.sbom(self.bom("a.json", deps[:1], local))
        self.assertEqual(code, 1, text)
        self.assertIn("serde_json@1.0.1: not in the SBOM", text)

    def test_other_version_other_ecosystem_and_bare_name_do_not_count(self):
        local, deps = self.full()
        for stand_in in (component("serde_json", "1.0.2"),
                         {"name": "serde_json", "version": "1.0.1"},
                         {"name": "serde_json", "purl": "pkg:npm/serde_json@1.0.1"}):
            code, text = self.sbom(self.bom("a.json", [deps[0], stand_in], local))
            self.assertEqual(code, 1, text)

    def test_seeded_local_path_component_does_not_stand_in_for_a_registry_package(self):
        local, deps = self.full()
        for query in ("download_url=file://.", "vcs_url=git%2Bhttps://example.invalid/x",
                      "repository_url=https://example.invalid"):
            stand_in = component("serde_json", "1.0.1")
            stand_in["purl"] += "?" + query
            code, text = self.sbom(self.bom("a.json", [deps[0], stand_in], local))
            self.assertEqual(code, 1, text)
            self.assertIn("serde_json@1.0.1: only a non-registry component in the SBOM", text)

    def test_seeded_registry_component_without_sha256_fails(self):
        local, deps = self.full()
        del deps[0]["hashes"]
        code, text = self.sbom(self.bom("a.json", deps, local))
        self.assertEqual(code, 1, text)
        self.assertIn("serde@1.0.0: no SHA-256 in the SBOM", text)

    def test_wrong_hash_fails(self):
        local, deps = self.full()
        deps[0] = component("serde", sha="b" * 64)
        code, text = self.sbom(self.bom("a.json", deps, local))
        self.assertEqual(code, 1, text)
        self.assertIn("SHA-256 differs", text)

    def test_registry_component_does_not_stand_in_for_a_twin_from_elsewhere(self):
        local, deps = self.full()
        for source in ("", 'source = "git+https://example.invalid/serde#0000000"\n'):
            lock = self.write("t.lock", GOOD.read_text() +
                              f'\n[[package]]\nname = "serde"\nversion = "1.0.0"\n{source}')
            code, text = self.sbom(self.bom("a.json", deps, local), lock=lock)
            self.assertEqual(code, 1, text)
            self.assertIn("serde@1.0.0: only a registry component in the SBOM", text)
            twin = component("serde")
            twin["purl"] += "?download_url=file://."
            code, text = self.sbom(self.bom("b.json", [*deps, twin], local), lock=lock)
            self.assertEqual(code, 0, text)

    def test_registry_lock_entry_without_a_checksum_fails(self):
        local, deps = self.full()
        lock = self.write("n.lock", GOOD.read_text().replace(f'checksum = "{"a" * 64}"\n', "", 1))
        code, text = self.sbom(self.bom("a.json", deps, local), lock=lock)
        self.assertEqual(code, 1, text)
        self.assertIn("serde@1.0.0: no checksum in the lock file", text)

    def test_cannot_check(self):
        for text in ("{", "[]", "{}", '{"bomFormat":"CycloneDX","bomFormat":"CycloneDX"}',
                     '{"bomFormat":"CycloneDX","specVersion":"1.5","components":[1]}',
                     '{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"purl":"pkg:cargo/x"}]}'):
            self.assertEqual(self.sbom(self.write("a.json", text))[0], 2, text)
        self.assertEqual(self.sbom(self.tmp / "absent")[0], 2)


class Compare(Temp):
    def setUp(self):
        super().setUp()
        for side in "ab":
            self.write(f"{side}/bin/tool", "same bytes")
        self.a, self.b = self.tmp / "a", self.tmp / "b"
        self.expect = self.write("expect", "bin/tool\n")

    def compare(self, a=None, b=None):
        return call(compare_builds, "--expect", self.expect, a or self.a, b or self.b)

    def test_identical_directories_pass(self):
        self.assertEqual(self.compare()[0], 0)

    def test_seeded_one_byte_difference_fails(self):
        self.write("b/bin/tool", "same byteZ")
        code, text = self.compare()
        self.assertEqual(code, 1, text)
        self.assertIn("bin/tool: differs", text)

    def test_missing_and_unlisted_artefacts_fail(self):
        self.write("b/extra", "x")
        self.assertIn("extra: not in", self.compare()[1])
        self.expect.write_text("bin/tool\nbin/other\n")
        code, text = self.compare()
        self.assertEqual(code, 1)
        self.assertIn("bin/other: missing from build A", text)

    def test_sums_file_in_repro_check_format(self):
        sums = self.write("SUMS", f"{compare_builds.sha256_file(self.a / 'bin/tool')}  ./bin/tool\n")
        self.assertEqual(self.compare(b=sums)[0], 0)

    def test_cannot_check(self):
        self.assertEqual(self.compare(b=self.a)[0], 2)
        self.assertEqual(self.compare(b=self.tmp / "absent")[0], 2)
        self.assertEqual(self.compare(b=self.write("s", "nonsense\n"))[0], 2)
        (self.tmp / "empty").mkdir()
        self.assertEqual(self.compare(b=self.tmp / "empty")[0], 2)
        (self.b / "link").symlink_to(self.a / "bin/tool")
        self.assertEqual(self.compare()[0], 2)
        self.expect.write_text("")
        self.assertEqual(self.compare()[0], 2)


if __name__ == "__main__":
    unittest.main()
