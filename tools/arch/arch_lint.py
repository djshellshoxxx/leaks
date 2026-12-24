#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Architecture lint (RM0-09): dependency direction and trust tiers between workspace crates.

Reads Cargo.toml files, security/classification.toml and tools/arch/arch.toml; no cargo, no
network. Dev-dependencies do not ship and are exempt from AR004-AR007 and AR009.

  AR001  crate missing from arch.toml, or arch.toml names a crate that does not exist
  AR002  crate has no "crates/<name>/" tier rule in classification.toml
  AR003  first-party dependency that is not a path to a workspace crate of that name
  AR004  layer direction (06 §5: L1 -> L2 -> L3 -> L4, L3 -> L5)
  AR005  T0/T1 crate depends on a T2 crate (27 §4, ADR-020)
  AR006  T2 crate depends on a trust-path crate it must not link (07 BE-045, IMPL-RM9 P3)
  AR007  a process links another process's server code (06 §6-§7: they talk over IPC)
  AR008  stale or malformed deviation record
  AR009  a runtime crate depends on a build tool

Usage: python3 tools/arch/arch_lint.py [--root DIR]
"""
import sys

from archlib import CannotCheck, HERE, cargo_tree, edges, load_cargo, run

# 06 §5. An edge is allowed when the target's layer is listed for the source's layer.
# L2 -> L5 is allowed only to a process crate (an IPC client, checked by AR007).
LAYERS = {
    "L1": {"L1", "L4"},
    "L2": {"L1", "L2", "L3", "L4"},
    "L3": {"L3", "L4", "L5"},
    "L4": {"L4"},
    "L5": {"L4", "L5"},
    "tool": {"L4", "tool"},
}
TIERS = {"T0": 0, "T1": 1, "T2": 2}
# 07 BE-045 (no candor-core private-key APIs) and IMPL-RM9 P3 (no intake, sealer, source).
T2_FORBIDDEN = ("candor-core", "candor-sealer", "candor-intake-", "candor-source-")


def t2_forbidden(name):
    return any(name == p or (p.endswith("-") and name.startswith(p)) for p in T2_FORBIDDEN)


def load_model(path):
    """(crate name -> entry, deviations) from arch.toml."""
    model = cargo_tree.load_toml(path.parent, path.name)
    if model.get("schema") != 1:
        raise CannotCheck(f"{path.name}: schema must be 1")
    crates = {}
    for entry in model.get("crate", []):
        name, layer = entry.get("name"), entry.get("layer")
        if not name or name in crates or layer not in LAYERS or not isinstance(entry.get("process"), bool) \
                or not entry.get("source"):
            raise CannotCheck(f"{path.name}: bad or duplicate [[crate]] entry {name!r}")
        crates[name] = entry
    if not crates:
        raise CannotCheck(f"{path.name}: no [[crate]] entries")
    return crates, model.get("deviation", [])


def tiers(root, names):
    """crate name -> strictest tier of its classification rules, or None."""
    data = cargo_tree.load_toml(root, "security/classification.toml")
    out = dict.fromkeys(names)
    nested = []
    for rule in data.get("rule", []):
        path, tier = rule.get("path", ""), rule.get("tier")
        parts = path.split("/")
        if parts[0] != "crates" or len(parts) < 3 or parts[1] not in out:
            continue
        if tier not in TIERS:
            raise CannotCheck(f"classification.toml: {path} has tier {tier!r}")
        if path == f"crates/{parts[1]}/":
            out[parts[1]] = tier
        else:
            nested.append((parts[1], tier))
    for name, tier in nested:
        if out[name] is not None and TIERS[tier] < TIERS[out[name]]:
            out[name] = tier
    return out


def enables_server(edge, target_toml):
    """Why this edge links the target's server code, or None."""
    features = target_toml.get("features", {})
    if "server" not in features:
        return "the target does not separate its server code behind a `server` feature"
    wanted = list(edge.spec.get("features", []))
    if edge.spec.get("default-features", edge.spec.get("default_features", True)) is not False:
        wanted.append("default")
    seen = set()
    while wanted:
        feature = wanted.pop()
        if feature == "server":
            return "the `server` feature is enabled (set default-features = false)"
        if feature not in seen:
            seen.add(feature)
            wanted += features.get(feature, [])
    return None


def forwards_server(source_toml, dep_name):
    """A feature of the dependant that switches the dependency's server code on."""
    wanted = {f"{dep_name}/server", f"{dep_name}?/server", f"{dep_name}/default", f"{dep_name}?/default"}
    return sorted(f for f, values in source_toml.get("features", {}).items() if wanted & set(values))


def check(root, model_path=None):
    model, deviations = load_model(model_path or HERE / "arch.toml")
    cargo = load_cargo(root)
    by_dir = {rel: c["name"] for rel, c in cargo.crates.items()}
    names = set(by_dir.values())
    tier = tiers(root, names)
    errors, notes, found = [], [], {}
    count = 0

    for name in sorted(names - set(model)):
        errors.append(("AR001", f"{name} is not in arch.toml"))
    for name in sorted(set(model) - names):
        errors.append(("AR001", f"arch.toml names {name}, which is not a workspace crate"))
    for name in sorted(names):
        if tier[name] is None:
            errors.append(("AR002", f"{name} has no tier rule in security/classification.toml"))

    for rel in sorted(cargo.crates):
        source = by_dir[rel]
        for edge in edges(cargo, rel):
            dep = edge.package
            where = f"{source} -> {dep} ({edge.kind})"
            if edge.target is None:
                if dep in names:
                    errors.append(("AR003", f"{where}: first-party crate taken from a registry or git"))
                continue
            if by_dir.get(edge.target) != dep:
                errors.append(("AR003", f"{where}: path '{edge.target}' is not that workspace crate"))
                continue
            if edge.kind == "dev-dependencies" or source not in model or dep not in model:
                continue
            count += 1
            src, dst = model[source], model[dep]
            layer_ok = dst["layer"] in LAYERS[src["layer"]] or \
                (src["layer"], dst["layer"]) == ("L2", "L5") and dst["process"]
            if dst["layer"] == "tool" and src["layer"] != "tool":
                errors.append(("AR009", f"{where}: {dep} is a build tool"))
            elif not layer_ok:
                errors.append(("AR004", f"{where}: {src['layer']} may not depend on {dst['layer']} (06 §5)"))
            a, b = tier[source], tier[dep]
            if a and b:
                if a != "T2" and b == "T2":
                    errors.append(("AR005", f"{where}: {a} code depends on T2 code (27 §4)"))
                if a == "T2" and t2_forbidden(dep):
                    errors.append(("AR006", f"{where}: a T2 crate may not link {dep} (BE-045, IMPL-RM9 P3)"))
                if a == "T0" and b == "T1":
                    notes.append(f"{where}: T0 links T1 code; no spec rule forbids it, not an error")
            if src["process"] and dst["process"]:
                why = enables_server(edge, cargo.crates[edge.target]["toml"])
                forwarded = forwards_server(cargo.crates[rel]["toml"], edge.name)
                if not why and forwarded:
                    why = f"feature '{forwarded[0]}' switches its server code on"
                if why:
                    found[(source, dep, "AR007")] = f"{where}: {why}"

    used = set()
    for dev in deviations:
        key = (dev.get("from"), dev.get("to"), dev.get("rule"))
        if key[2] != "AR007" or not dev.get("date") or not dev.get("reason") or key in used:
            errors.append(("AR008", f"deviation {key} needs rule AR007, date and reason, once"))
        elif key not in found:
            errors.append(("AR008", f"stale deviation {key}: nothing to excuse; remove it"))
        else:
            used.add(key)
            notes.append(f"DEVIATION {found[key]} (recorded {dev['date']}): {dev['reason']}")
    errors += [(key[2], message) for key, message in found.items() if key not in used]
    return errors, notes, f"{len(names)} crates, {count} shipped first-party edges, {len(used)} deviations"


if __name__ == "__main__":
    sys.exit(run("arch_lint", check, sys.argv[1:]))
