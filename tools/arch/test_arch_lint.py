#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Seeded failing fixtures for arch_lint.py, and the checked-in tree."""
import pathlib
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import arch_lint  # noqa: E402
from archlib import CannotCheck, HERE, ROOT  # noqa: E402

CRATES = {  # name: (layer, process, tier)
    "candor-core": ("L4", False, "T0"),
    "candor-log": ("L4", False, "T1"),
    "candor-sealer": ("L3", True, "T0"),
    "candor-intake-web": ("L2", True, "T1"),
    "candor-case-db": ("L5", False, "T1"),
    "candor-ee-x": ("L3", False, "T2"),
    "candor-gate": ("tool", False, "T1"),
    "candor-lib": ("L3", False, "T1"),
    "candor-desk-keystore": ("L4", False, "T1"),
}
SERVER = '[features]\ndefault = ["server"]\nserver = []\n'
CLIENT_ONLY = 'candor-sealer = { path = "../candor-sealer", default-features = false }'


def dep(name):
    return f'{name} = {{ path = "../{name}" }}'


def write(root, rel, text):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


class ArchLint(unittest.TestCase):
    def codes(self, deps=None, crates=CRATES, model=CRATES, extra="", features=None, kind="dependencies"):
        deps, features = deps or {}, {"candor-sealer": SERVER, **(features or {})}
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            write(root, "Cargo.toml", '[workspace]\nmembers = ["crates/*"]\n')
            rules = ["schema = 1"]
            for name, (_, _, tier) in crates.items():
                lines = "\n".join(deps.get(name, []))
                write(root, f"crates/{name}/Cargo.toml",
                      f'[package]\nname = "{name}"\n{features.get(name, "")}\n[{kind}]\n{lines}\n')
                if tier:
                    rules.append(f'[[rule]]\npath = "crates/{name}/"\ntier = "{tier}"')
            write(root, "security/classification.toml", "\n".join(rules) + "\n")
            entries = ["schema = 1"] + [
                f'[[crate]]\nname = "{n}"\nlayer = "{layer}"\nprocess = {str(p).lower()}\nsource = "test"'
                for n, (layer, p, _) in model.items()]
            write(root, "arch.toml", "\n".join(entries) + "\n" + extra)
            errors, _, _ = arch_lint.check(root, root / "arch.toml")
            return sorted({code for code, _ in errors})

    def test_clean_tree(self):
        self.assertEqual(self.codes({"candor-sealer": [dep("candor-core"), dep("candor-log")],
                                     "candor-intake-web": [CLIENT_ONLY]}), [])

    def test_unmapped_stale_and_untiered(self):
        model = {k: v for k, v in CRATES.items() if k != "candor-log"}
        self.assertEqual(self.codes(model=model), ["AR001"])
        self.assertEqual(self.codes(model={**CRATES, "candor-gone": ("L4", False, "T1")}), ["AR001"])
        self.assertEqual(self.codes(crates={**CRATES, "candor-log": ("L4", False, None)}), ["AR002"])

    def test_substituted_first_party_dependency(self):
        self.assertEqual(self.codes({"candor-sealer": ['candor-core = "=1.0.0"']}), ["AR003"])
        self.assertEqual(self.codes({"candor-sealer": ['x = { path = "../../x", package = "candor-core" }']}),
                         ["AR003"])

    def test_layer_direction(self):
        self.assertEqual(self.codes({"candor-core": [dep("candor-case-db")]}), ["AR004"])
        self.assertEqual(self.codes({"candor-case-db": [dep("candor-intake-web")]}), ["AR004"])
        self.assertEqual(self.codes({"candor-intake-web": [dep("candor-case-db")]}), ["AR004"])

    def test_renamed_and_build_dependencies_are_checked(self):
        renamed = 'db = { path = "../candor-case-db", package = "candor-case-db" }'
        self.assertEqual(self.codes({"candor-core": [renamed]}), ["AR004"])
        self.assertEqual(self.codes({"candor-core": [dep("candor-case-db")]}, kind="build-dependencies"), ["AR004"])

    def test_dev_dependencies_are_exempt(self):
        self.assertEqual(self.codes({"candor-core": [dep("candor-case-db")]}, kind="dev-dependencies"), [])

    def test_trust_tiers(self):
        self.assertEqual(self.codes({"candor-sealer": [dep("candor-ee-x")]}), ["AR005"])
        self.assertEqual(self.codes({"candor-ee-x": [dep("candor-core")]}), ["AR006"])
        self.assertEqual(self.codes({"candor-ee-x": [dep("candor-log")]}), [])

    def test_nested_rule_raises_the_crate_tier(self):
        nested = '[[rule]]\npath = "crates/candor-ee-x/src/k.rs"\ntier = "T0"\n'
        with tempfile.TemporaryDirectory() as tmp:
            write(pathlib.Path(tmp), "security/classification.toml",
                  '[[rule]]\npath = "crates/candor-ee-x/"\ntier = "T2"\n' + nested)
            self.assertEqual(arch_lint.tiers(pathlib.Path(tmp), ["candor-ee-x"]), {"candor-ee-x": "T0"})

    def test_process_links_server_code(self):
        web = "candor-intake-web"
        self.assertEqual(self.codes({web: [dep("candor-sealer")]}), ["AR007"])
        asks = 'candor-sealer = { path = "../candor-sealer", default-features = false, features = ["all"] }'
        self.assertEqual(self.codes({web: [asks]}, features={"candor-sealer": SERVER + 'all = ["server"]\n'}),
                         ["AR007"])
        forward = '[features]\nfull = ["candor-sealer/server"]\n'
        self.assertEqual(self.codes({web: [CLIENT_ONLY]}, features={web: forward}), ["AR007"])
        self.assertEqual(self.codes({web: [CLIENT_ONLY]}, features={"candor-sealer": ""}), ["AR007"])
        renamed = 's = { path = "../candor-sealer", package = "candor-sealer", default-features = false }'
        self.assertEqual(self.codes({web: [renamed]}, features={web: '[features]\nfull = ["s/server"]\n'}), ["AR007"])

    def test_server_code_through_a_library(self):
        web, lib = "candor-intake-web", "candor-lib"
        lib_client = 'candor-sealer = { path = "../candor-sealer", default-features = false }'
        self.assertEqual(self.codes({web: [dep(lib)], lib: [dep("candor-sealer")]}), ["AR007"])
        self.assertEqual(self.codes({web: [dep(lib)], lib: [lib_client]}), [])
        # Unified: the client-only direct edge does not undo what the library asks for.
        self.assertEqual(self.codes({web: [CLIENT_ONLY, dep(lib)], lib: [dep("candor-sealer")]}), ["AR007"])
        self.assertEqual(self.codes({web: [dep(lib)], lib: [dep("candor-sealer")]}, kind="dev-dependencies"), [])
        optional = 'candor-sealer = { path = "../candor-sealer", optional = true }'
        weak = '[features]\nx = ["candor-sealer?/server"]\n'
        deps = {web: [dep(lib)], lib: [optional]}
        self.assertEqual(self.codes(deps, features={lib: weak}), [])  # never switched on
        on = dep(lib).replace(" }", ', features = ["candor-sealer"] }')
        self.assertEqual(self.codes({web: [on], lib: [optional]}), ["AR007"])

    def test_optional_workspace_dependency_stays_optional(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            write(root, "Cargo.toml", '[workspace]\nmembers = ["crates/*"]\n[workspace.dependencies]\n'
                                      'candor-core = { path = "crates/candor-core" }\n')
            write(root, "crates/a/Cargo.toml", '[package]\nname = "a"\n[dependencies]\n'
                                               'candor-core = { workspace = true, optional = true }\n')
            write(root, "crates/candor-core/Cargo.toml", '[package]\nname = "candor-core"\n')
            edge, = arch_lint.edges(arch_lint.load_cargo(root), "crates/a")
            self.assertTrue(edge.spec.get("optional"))

    def test_forwarded_feature_is_expanded_in_the_target(self):
        web = "candor-intake-web"
        features = {"candor-sealer": SERVER + 'all = ["server"]\n', web: '[features]\nfull = ["candor-sealer/all"]\n'}
        self.assertEqual(self.codes({web: [CLIENT_ONLY]}, features=features), ["AR007"])
        with self.assertRaises(CannotCheck):
            self.codes({web: [CLIENT_ONLY]}, features={web: '[features]\nfull = ["candor-sealer/nope"]\n'})

    def test_t2_reaches_trust_path_code_indirectly(self):
        self.assertEqual(self.codes({"candor-ee-x": [dep("candor-log")], "candor-log": [dep("candor-core")]}),
                         ["AR006"])
        self.assertEqual(self.codes({"candor-ee-x": [dep("candor-desk-keystore")],
                                     "candor-desk-keystore": [dep("candor-core")]}), ["AR006"])

    def test_build_tool_dependency(self):
        self.assertEqual(self.codes({"candor-sealer": [dep("candor-gate")]}), ["AR009"])

    def test_deviations(self):
        record = ('[[deviation]]\nfrom = "candor-intake-web"\nto = "candor-sealer"\nrule = "AR007"\n'
                  'date = "2000-01-01"\nreason = "r"\naccepted_by = "test"\n')
        deps = {"candor-intake-web": [dep("candor-sealer")]}
        self.assertEqual(self.codes(deps, extra=record), [])
        self.assertEqual(self.codes(extra=record), ["AR008"])  # stale
        self.assertEqual(self.codes(deps, extra=record.replace('"r"', '""')), ["AR007", "AR008"])
        unowned = record.replace('accepted_by = "test"\n', "")
        self.assertEqual(self.codes(deps, extra=unowned), ["AR007", "AR008"])
        self.assertEqual(self.codes(deps, extra=record.replace("AR007", "AR004")), ["AR007", "AR008"])

    def test_cannot_check(self):
        with self.assertRaises(CannotCheck):
            self.codes(model={})
        with tempfile.TemporaryDirectory() as tmp:
            run = subprocess.run([sys.executable, str(HERE / "arch_lint.py"), "--root", tmp],
                                 capture_output=True, text=True)
            self.assertEqual(run.returncode, 2, run.stderr)

    def test_repository(self):
        # One known violation is open (no maintainer has accepted it). When
        # crates/candor-intake-web/Cargo.toml is fixed, this expectation becomes [].
        errors, _, _ = arch_lint.check(ROOT)
        self.assertEqual([(code, message.split(":")[0]) for code, message in errors],
                         [("AR007", "candor-intake-web -> candor-intake-store")])


if __name__ == "__main__":
    unittest.main()
