# SPDX-License-Identifier: AGPL-3.0-or-later
"""License lint: one seeded violation per rule, bound and way round the inventory.

Every case starts from fixtures/license_boundary/good, which passes, and adds one thing.
"""
import contextlib
import io
import pathlib
import shutil
import sys
import tempfile
import unittest
from unittest import mock

TOOLS = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(TOOLS))
import license_boundary_lint as L  # noqa: E402
import lint_io  # noqa: E402

GOOD = TOOLS / "tests" / "fixtures" / "license_boundary" / "good"
AGPL_RS = "// SPDX-License-Identifier: AGPL-3.0-or-later\n"
BUSL_RS = "// SPDX-License-Identifier: BUSL-1.1\n"
HASH = "# SPDX-License-Identifier: AGPL-3.0-or-later\n"
DUAL_HASH = "# SPDX-License-Identifier: Apache-2.0 OR MIT\n"
WEB = "crates/candor-web"
DESK = '[package]\nname = "candor-desk"\nlicense = "MIT"\n'


def package(name, licence="AGPL-3.0-or-later", more=""):
    head = DUAL_HASH if licence == L.DUAL else HASH
    return f'{head}[package]\nname = "{name}"\nlicense = "{licence}"\n{more}'


class Case(unittest.TestCase):
    def tree(self, files=(), append=()):
        d = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, d)
        shutil.copytree(GOOD, d, dirs_exist_ok=True)
        for path, text in dict(files).items():
            (d / path).parent.mkdir(parents=True, exist_ok=True)
            (d / path).write_text(text)
        for path, text in dict(append).items():
            with (d / path).open("a") as f:
                f.write(text)
        return d

    def exit_code(self, d):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return L.main(["--root", str(d)])

    def errors(self, files=(), append=()):
        return [f"{where}: {msg}" for where, msg in L.run_lint(self.tree(files, append)).errors]

    def flagged(self, where, fragment, files=(), append=()):
        """The change is an error at `where`, and it makes the exit code 1."""
        d = self.tree(files, append)
        found = [f"{w}: {m}" for w, m in L.run_lint(d).errors]
        self.assertTrue(any(e.startswith(where + ":") and fragment in e for e in found),
                        f"no {fragment!r} at {where!r} in {found}")
        self.assertEqual(self.exit_code(d), 1)

    def refused(self, fragment, files=(), append=()):
        with self.assertRaises(L.CannotCheck) as e:
            L.run_lint(self.tree(files, append))
        self.assertIn(fragment, str(e.exception))


class Inventory(Case):  # AUD-RM0-LNT-02
    def test_a_member_outside_crates(self):
        files = {"apps/desk/Cargo.toml": DESK, "apps/desk/src/lib.rs": BUSL_RS,
                 "Cargo.toml": HASH + '[workspace]\nmembers = ["crates/*", "apps/desk"]\n'}
        self.flagged("Cargo.toml", "workspace member 'apps/desk' is not in the licence inventory", files)
        self.flagged("apps/desk/Cargo.toml", "manifest outside crates/*", files)
        self.flagged("apps/desk/src/lib.rs", "SPDX 'BUSL-1.1'", files)

    def test_a_manifest_nobody_lists(self):
        for path in ("ee/candor-ee/Cargo.toml", ".hidden/Cargo.toml", "crates/candor-web/inner/Cargo.toml",
                     "crates/group/deep/x/Cargo.toml", "tools/x/Cargo.toml"):
            self.flagged(path, "manifest outside crates/*", {path: package("candor-ee", "LicenseRef-EE")})

    def test_members_in_unscanned_or_missing_places(self):
        def members(*names):
            return {"Cargo.toml": HASH + f'[workspace]\nmembers = {list(names)}\n'}
        self.flagged("Cargo.toml", "'target/x' is not in the licence inventory",
                     members("crates/*", "target/*") | {"target/x/Cargo.toml": DESK})
        self.flagged("Cargo.toml", "outside the repository", members("crates/*", "../other"))
        self.flagged("Cargo.toml", "outside the repository", members("/srv/other"))
        self.flagged("Cargo.toml", "'apps/none' has no Cargo.toml", members("apps/none"))
        self.flagged("Cargo.toml", "'target/x' is not in",
                     {"Cargo.toml": HASH + '[workspace]\nmembers = []\ndefault-members = ["target/x"]\n',
                      "target/x/Cargo.toml": DESK})

    def test_root_package_and_foreign_workspace(self):
        self.flagged("Cargo.toml", "a root package", append={"Cargo.toml": '[package]\nname = "r"\n'})
        self.flagged(f"{WEB}/Cargo.toml", "package.workspace",
                     {f"{WEB}/Cargo.toml": package("candor-web", more='workspace = "../../ee"\n')})

    def test_fuzz_crates_are_checked(self):
        fuzz = f"{WEB}/fuzz/Cargo.toml"
        self.assertEqual(self.errors({fuzz: package("candor-web-fuzz")}), [])
        self.flagged(fuzz, "requires 'AGPL-3.0-or-later'", {fuzz: package("candor-web-fuzz", "MIT")})

    def test_no_crates_is_refused(self):
        d = self.tree()
        shutil.rmtree(d / "crates")
        self.assertRaisesRegex(L.CannotCheck, "no crates found", L.run_lint, d)


class Sources(Case):  # AUD-RM0-LNT-02, -03
    def test_target_paths_stay_in_the_crate(self):
        ee = {"ee/x/src/lib.rs": BUSL_RS}
        for table in ("[lib]", "[[bin]]", "[[test]]", "[[bench]]", "[[example]]"):
            self.flagged(f"{WEB}/Cargo.toml", "'ee/x/src/lib.rs' is not a checked source file of this crate",
                         ee, {f"{WEB}/Cargo.toml": f'{table}\npath = "../../ee/x/src/lib.rs"\n'})
        self.flagged(f"{WEB}/Cargo.toml", "build script",
                     ee | {f"{WEB}/Cargo.toml": package("candor-web", more='build = "../../ee/x/src/lib.rs"\n')})
        self.flagged(f"{WEB}/Cargo.toml", "[lib] path: 'crates/candor-web/target/lib.rs'",
                     {f"{WEB}/target/lib.rs": BUSL_RS}, {f"{WEB}/Cargo.toml": '[lib]\npath = "target/lib.rs"\n'})
        self.assertEqual(self.errors(append={f"{WEB}/Cargo.toml": '[lib]\npath = "src/lib.rs"\n'}), [])

    def test_included_sources_stay_in_the_crate(self):
        lib = f"{WEB}/src/lib.rs"
        for line in ('#[path = "../../../docs/x.rs"]\nmod x;', '#[cfg_attr(unix, path = "../../../docs/x.rs")]\nmod x;',
                     'include!("../../../docs/x.rs");', 'include!{ r#"../../../docs/x.rs"# }'):
            self.flagged(lib, "'docs/x.rs' is not a checked source file of this crate",
                         {"docs/x.rs": BUSL_RS}, {lib: line})
        self.flagged(lib, "computed path", append={lib: 'include!(concat!(env!("X"), "/x.rs"));'})
        self.assertEqual(self.errors({f"{WEB}/src/y.rs": AGPL_RS}, {lib: '#[path = "y.rs"]\nmod x;'}), [])
        self.assertEqual(self.errors(append={lib: '#[template(path = "a.html")]\nstruct A;'}), [])

    def test_build_directory_names_inside_a_crate_are_checked(self):
        for name in ("target", "corpus", "artifacts", "coverage", "__pycache__", "node_modules"):
            path = f"{WEB}/src/{name}/mod.rs"
            self.flagged(path, "SPDX 'BUSL-1.1'", {path: BUSL_RS})
            self.flagged(path, "missing SPDX", {path: "fn f() {}\n"})
        skipped = {f"{WEB}/fuzz/{d}/x.rs": BUSL_RS for d in ("target", "corpus", "artifacts", "coverage")}
        self.assertEqual(self.errors(skipped | {f"{WEB}/target/x.rs": BUSL_RS, "target/x.rs": BUSL_RS}), [])

    def test_every_file_type_is_checked_or_exempt(self):
        for path in (f"{WEB}/a.js", f"{WEB}/src/a.c", f"{WEB}/tests/a.unknown", f"{WEB}/LICENSE.extra",
                     "deploy/x.manifest", "newdir/a.go", "a.sh", f"{WEB}/fuzz/seeds/evil.rs"):
            self.flagged(path, "SPDX 'BUSL-1.1'", {path: "SPDX-License-Identifier: BUSL-1.1\n"})
            self.flagged(path, "missing SPDX", {path: "x\n"})
        self.assertEqual(self.errors({
            "docs/a.html": "x", f"{WEB}/README.md": "x", f"{WEB}/fuzz/seeds/f/001": "x", "Cargo.lock": "",
            f"{WEB}/tests/vectors/a.json": "{}", f"{WEB}/tests/ui/a.stderr": "x", "tools/__pycache__/a.pyc": "x"}), [])

    def test_a_second_header_with_another_licence(self):
        lib = f"{WEB}/src/lib.rs"
        self.flagged(lib, "second SPDX header 'BUSL-1.1'", append={lib: "\n" * 50 + BUSL_RS})
        self.flagged(lib, "second SPDX header 'MIT'", append={lib: "/* SPDX-License-Identifier: MIT */\n"})
        self.assertEqual(self.errors(append={lib: AGPL_RS + 'let s = "SPDX-License-Identifier: MIT";\n'}), [])


class Dependencies(Case):
    def web(self, table, more=""):
        return {f"{WEB}/Cargo.toml": package("candor-web", more=table)} | dict(more or {})

    def test_forbidden_sources_in_every_table(self):
        for kind in ("dependencies", "dev-dependencies", "build-dependencies", "dev_dependencies",
                     "build_dependencies", "target.'cfg(unix)'.dependencies"):
            self.flagged(f"{WEB}/Cargo.toml", "git or alternative-registry",
                         self.web(f'[{kind}]\nx = {{ git = "https://example.invalid/x" }}\n'))
        for key in ("registry", "registry-index"):
            self.flagged(f"{WEB}/Cargo.toml", "git or alternative-registry",
                         self.web(f'[dependencies]\nx = {{ version = "1", {key} = "vendor" }}\n'))
        self.flagged(f"{WEB}/Cargo.toml", "key 'base' is not covered",
                     self.web('[dependencies]\nx = { base = "ee", path = "x" }\n'))

    def test_first_party_dependency_with_a_wrong_licence(self):
        self.flagged(f"{WEB}/Cargo.toml", "'crates/candor-x' is not an allowed first-party crate",
                     self.web('[dependencies]\ncandor-x = { path = "../candor-x" }\n',
                              {"crates/candor-x/Cargo.toml": package("candor-x", "MIT")}))

    def test_permissive_crate_may_use_an_agpl_crate_only_in_dev_and_fuzz(self):
        core = "crates/candor-core/Cargo.toml"
        dep = 'dependencies]\ncandor-web = { path = "../candor-web" }\n'
        self.flagged(core, "permissive crate depends on", append={core: "[" + dep})
        self.flagged(core, "permissive crate depends on", append={core: "[build-" + dep})
        self.assertEqual(self.errors(append={core: "[dev-" + dep}), [])
        fuzz = package("candor-core-fuzz", L.DUAL, "[" + dep.replace("../candor-web", "../../candor-web"))
        self.assertEqual(self.errors({"crates/candor-core/fuzz/Cargo.toml": fuzz}), [])

    def test_workspace_dependencies(self):
        use = "[dependencies]\nx.workspace = true\n"
        root = HASH + '[workspace]\nmembers = ["crates/*"]\n[workspace.dependencies]\n'
        self.flagged(f"{WEB}/Cargo.toml", "not in [workspace.dependencies]", self.web(use))
        self.flagged(f"{WEB}/Cargo.toml", "git or alternative-registry",
                     self.web(use, {"Cargo.toml": root + 'x = { git = "https://example.invalid/x" }\n'}))
        # the path of an inherited dependency is relative to the workspace root
        self.assertEqual(self.errors(self.web(use, {"Cargo.toml": root + 'x = { path = "crates/candor-core" }\n'})), [])
        self.flagged(f"{WEB}/Cargo.toml", "'ee/x' is not an allowed", self.web(use, {
            "Cargo.toml": root + 'x = { path = "ee/x" }\n'}))

    def test_a_fuzz_workspace_inherits_from_itself(self):
        fuzz = f"{WEB}/fuzz/Cargo.toml"
        own = '[dependencies]\nx.workspace = true\n[workspace]\n[workspace.dependencies]\nx = { path = "%s" }\n'
        self.assertEqual(self.errors({fuzz: package("f", more=own % "..")}), [])
        self.flagged(fuzz, "'crates/ee' is not an allowed", {fuzz: package("f", more=own % "../../ee")})


class Inheritance(Case):  # AUD-RM0-LNT-07
    WEB_INHERITS = {f"{WEB}/Cargo.toml": HASH + '[package]\nname = "candor-web"\nlicense.workspace = true\n'}

    def test_workspace_package_is_the_source(self):
        good = {"Cargo.toml": f'[workspace.package]\nlicense = "{L.AGPL}"\n'}
        self.assertEqual(self.errors(self.WEB_INHERITS, good), [])
        self.flagged(f"{WEB}/Cargo.toml", "licence 'BUSL-1.1'", self.WEB_INHERITS,
                     {"Cargo.toml": f'[workspace.package]\nlicense = "BUSL-1.1"\n[package]\nlicense = "{L.AGPL}"\n'})
        self.flagged(f"{WEB}/Cargo.toml", "no `license`", self.WEB_INHERITS)

    def test_license_file_beside_license(self):
        self.flagged(f"{WEB}/Cargo.toml", "names a second licence text",
                     {f"{WEB}/Cargo.toml": package("candor-web", more='license-file = "EE.txt"\n')})


class Substitution(Case):  # AUD-RM0-LNT-04
    def test_cargo_config(self):
        for name in (".cargo/config.toml", ".cargo/config", f"{WEB}/.cargo/config.toml", "deploy/.cargo/config"):
            self.flagged(name, "'patch' can substitute",
                         {name: HASH + '[patch.crates-io]\nsubtle = { path = "ee/foo" }\n'})
        for key, text in {"source": '[source.crates-io]\nreplace-with = "v"\n', "paths": 'paths = ["ee"]\n',
                          "include": 'include = ["x.toml"]\n', "registry": '[registry]\ndefault = "v"\n',
                          "registries": '[registries.v]\nindex = "https://example.invalid"\n',
                          "patch": 'patch.crates-io.subtle.path = "ee/foo"\n'}.items():
            self.flagged(".cargo/config.toml", f"'{key}' can substitute", {".cargo/config.toml": HASH + text})
        self.assertEqual(self.errors({".cargo/config.toml": HASH + '[build]\nrustflags = ["-Dwarnings"]\n'}), [])

    def test_patch_and_replace_in_any_manifest(self):
        fuzz = f"{WEB}/fuzz/Cargo.toml"
        for section in ("patch.crates-io", "replace"):
            name = section.split(".")[0]
            self.flagged("Cargo.toml", f"[{name}]", append={"Cargo.toml": f'[{section}]\nx = {{ path = "ee" }}\n'})
            self.flagged(fuzz, f"[{name}]", {fuzz: package("f", more=f'[{section}]\nx = {{ path = "ee" }}\n')})

    def test_lock_file_names_only_first_party_and_crates_io(self):
        def lock(name, source=None):
            return {"Cargo.lock": f'[[package]]\nname = "{name}"\nversion = "1.0.0"\n'
                                  + (f'source = "{source}"\n' if source else "")}
        crates_io = "registry+https://github.com/rust-lang/crates.io-index"
        self.assertEqual(self.errors(lock("candor-web")), [])
        self.assertEqual(self.errors(lock("subtle", crates_io)), [])
        self.flagged("Cargo.lock", "'subtle' is local", lock("subtle"))
        self.flagged("Cargo.lock", "'subtle' does not come from crates.io",
                     lock("subtle", "git+https://example.invalid"))
        self.flagged("Cargo.lock", "'candor-web' does not come", lock("candor-web", "registry+https://example.invalid"))


class Deny(Case):  # AUD-RM0-LNT-08
    def deny(self, text):
        return {"deny.toml": HASH + text}

    def test_only_reviewed_licences(self):
        for i in ("BUSL-1.1", "busl-1.1", "SSPL-1.0", "Elastic-2.0", "FSL-1.1-MIT", "LicenseRef-Candor-Enterprise",
                  "PolyForm-Noncommercial-1.0.0", "CC-BY-NC-4.0", "Commons-Clause", "GPL-2.0-only"):
            self.flagged("deny.toml", f"allows '{i}'", self.deny(f'[licenses]\nallow = ["MIT", "{i}"]\n'))

    def test_no_exception_relabelling_or_hiding(self):
        for fragment, text in {
                "exception for 'x'": '[licenses]\nexceptions = [{ allow = ["SSPL-1.0"], crate = "x" }]\n',
                "clarify": '[[licenses.clarify]]\ncrate = "candor-ee"\nexpression = "MIT"\nlicense-files = []\n',
                "ignore hides": "[licenses.private]\nignore = true\n",
                "confidence-threshold": "[licenses]\nconfidence-threshold = 0.1\n",
                "exclude hides": '[graph]\nexclude = ["candor-ee"]\n',
                "exclude-unpublished hides": "[graph]\nexclude-unpublished = true\n"}.items():
            self.flagged("deny.toml", fragment, self.deny(text))
        self.flagged(f"{WEB}/deny.toml", "second cargo-deny", {f"{WEB}/deny.toml": HASH})

    def test_deny_toml_is_required(self):
        d = self.tree()
        (d / "deny.toml").unlink()
        self.assertRaisesRegex(L.CannotCheck, "deny.toml not found", L.run_lint, d)


class Bounds(Case):
    def test_file_count(self):
        with mock.patch.object(lint_io, "MAX_FILES", 5):
            self.refused("more than 5 files")

    def test_symlinked_directory_and_unreadable_input(self):
        for link in (f"{WEB}/tests", "ee", f"{WEB}/fuzz"):
            d = self.tree()
            (d / link).symlink_to(d / "tools")
            self.assertRaisesRegex(L.CannotCheck, "symlink", L.run_lint, d)
        d = self.tree()
        (d / WEB / "src/a.rs").write_bytes(b"\xff\xfe")
        self.assertRaisesRegex(L.CannotCheck, "not UTF-8", L.run_lint, d)

    def test_unexpected_toml_structure_is_exit_2(self):
        for text in ("[dependencies]\nx = { path = [] , workspace = false }\n[target]\ny = 5\n", "dependencies = 5\n"):
            d = self.tree(append={f"{WEB}/Cargo.toml": text if text.startswith("[") else ""},
                          files={} if text.startswith("[") else {f"{WEB}/Cargo.toml": text})
            self.assertEqual(self.exit_code(d), 2)

    def test_long_header_line_is_linear(self):
        self.flagged(f"{WEB}/src/a.rs", "SPDX '' differs",
                     {f"{WEB}/src/a.rs": "// SPDX-License-Identifier:" + " " * 1_000_000 + "x\n"})


if __name__ == "__main__":
    unittest.main()
