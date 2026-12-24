<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# candor-limits

Typed Candor limits and timing constants (ST-167, ADR-047(11), RM1 R04 /
IMP-RM1-001). The single source is `tools/constants.json` (read-only here).

## Layout

- `src/generated.rs`: generated. Integer values are `u64` constants; other
  values are `&str` constants with the exact registry text. `REGISTRY` lists
  every entry in registry order, linked to its typed constant.
- `src/types.rs`: hand-written `Value` and `Entry` types.
- `src/lib.rs`: re-exports.
- `scripts/gen_constants.py`: regenerates `src/generated.rs`
  (`--check` exits 1 when the committed file is stale).
- `tests/registry_drift.rs`: fails on any change, addition, removal, reorder or
  re-typing between the JSON and the Rust values.
- `scripts/lint_literals.py`: report-only scan of other crates for integer
  literals equal to a registry value. It edits nothing and always exits 0.

## Use

```
python3 crates/candor-limits/scripts/gen_constants.py
cargo test -p candor-limits
python3 crates/candor-limits/scripts/lint_literals.py --min-value 10
```

## Limits

- No dependency beyond `serde_json` (dev-dependency only, already locked).
- The literal lint is heuristic (naive comment stripping, stops at the first
  `#[cfg(test)]`). It does not replace the ST-167 spec lint in `tools/`.
- Adoption in other crates is out of scope for R04 and waits for the round-1
  merge. The lint lists candidates only.
