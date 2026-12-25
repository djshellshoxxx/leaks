<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# candor-limits

Typed Candor limits and timing constants (ST-167, ADR-047(11), RM1 R04 /
IMP-RM1-001). The single source is `tools/constants.json` (read-only here).

## Layout

- `src/generated.rs`: generated. Integer values are `u64` constants. A time or
  size unit is part of the name (`STREAM_CHUNK_KIB`, `TIERW_SESSION_IDLE_MINUTES`).
  Other values are `&str` constants with the exact registry text; bounds, ranges,
  the decimal ratio and `t=N, p=M` also get parsed `u64` constants (`_MIN`,
  `_MAX`, `_BELOW`, `_LOW`/`_HIGH`, `_NUM`/`_DEN`, `_ITERATIONS`/`_LANES`).
  `REGISTRY` lists every entry in registry order, linked to its typed constant.
- `src/types.rs`: hand-written `Value` and `Entry` types.
- `src/lib.rs`: re-exports.
- `scripts/gen_constants.py`: regenerates `src/generated.rs`
  (`--check` exits 1 when the committed file is stale). It stops on an unknown
  registry field or unit.
- `tests/registry_drift.rs`: renders the expected `generated.rs` from the JSON
  (`tests/expected/`) and compares it byte for byte, checks every `REGISTRY` row
  against the JSON, rejects unmapped registry fields, and rejects constants in
  the hand-written sources. The lint-only fields (`*_patterns`) are not compared.
- `scripts/lint_literals.py`: report-only scan of other crates for integer
  literals equal to a registry value. It edits nothing and always exits 0.
- `scripts/test_scripts.py`: tests for the two scripts.

## Use

```
python3 crates/candor-limits/scripts/gen_constants.py
cargo test -p candor-limits
python3 crates/candor-limits/scripts/test_scripts.py
python3 crates/candor-limits/scripts/lint_literals.py --min-value 10
```

## Limits

- No dependency beyond `serde_json` (dev-dependency only, already locked).
- Free-text values (metrics period, publication slot, import and digest
  schedules, chaff rate) have no typed form.
- The `16 GiB` Enterprise override of the upload cap exists only inside the unit
  text, because the registry has no field for it.
- The literal lint is a value match, so candidates can be unrelated. It does not
  replace the ST-167 spec lint in `tools/`.
- `test_scripts.py` is not run by `cargo test` or CI.
- Adoption in other crates is out of scope for R04 and waits for the round-1
  merge. The lint lists candidates only.
