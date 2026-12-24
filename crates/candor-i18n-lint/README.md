<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# candor-i18n-lint

Translation security lint and per-locale approval gate for Candor's Fluent catalogs
(26 §12, I18N-005, I18N-006, IMP-RM6-001, and the validator half of IMP-RM6-002).

Translations are untrusted input. A compromised translator account could put a phishing
address or a reversed warning into safety guidance. This tool rejects the mechanical forms
of that. It cannot judge meaning, so human review (26 §12.2) is still required.

## Use

```text
candor-i18n-lint --catalogs DIR [--approvals DIR] [--source en] [--surface source-ui]
                 [--strict] [--require-enabled] [--report NEW-FILE]
candor-i18n-lint --catalogs DIR --skeleton LOCALE --report NEW-FILE
```

Layout: `DIR/<locale>/*.ftl` and, for approvals, `APPROVALS/<locale>.json`.

| Exit | Meaning |
|---|---|
| 0 | passed |
| 1 | error findings; with `--strict` also warnings; with `--require-enabled` also a disabled locale |
| 2 | could not check: usage, unreadable input, symlink or stray file, report not written |

The binary prints nothing (LOG-001). Pass `--report` to get the findings; the file must not
exist yet. Echoed catalog content is escaped to printable ASCII.

CI, pull requests: `--strict`. Release gate: add `--approvals DIR --require-enabled`.

The same checks are available as a library (`lint`, `skeleton`, `input::load`).

## Rules

| Code | Level | Rejects |
|---|---|---|
| `added-url`, `added-onion`, `added-email`, `added-handle`, `added-phone`, `added-html` | error | an address, contact or markup that is not byte-for-byte in the English message |
| `added-number` | error in `tier0`, `critical` and `legal` strings, else warning | a number of 2 to 6 digits whose value is not in the English message (hotlines, short codes, numbers split into groups) |
| `placeable-added`, `placeable-removed`, `shape-changed`, `unresolved-reference` | error | changed variables, terms, references, functions, value or attributes |
| `too-long`, `empty-translation` | error | more than 2.5 times the English length, or a blanked string |
| `bidi-control`, `invisible-char`, `control-char`, `bidi-mark` | error | reordering or invisible characters (LRM, RLM, ALM are only noted in right-to-left locales; ZWNJ and ZWJ are allowed inside joining scripts) |
| `mixed-script`, `foreign-script`, `lookalike-char`, `confusable-term` | error | look-alike letters |
| `extra-key`, `duplicate-key`, `parse-error`, `too-complex`, `unknown-class`, `detached-class` | error | obsolete or broken catalogs |
| `missing-key` | warning, or info for `ui` | untranslated strings |
| `stale-source`, `stale-translation`, `orphan-approval` | warning | approvals that no longer match |
| `bad-manifest` | error | an approval manifest that cannot be trusted as written |

Checks run on every string a message can render to (all selector branches, terms with the
arguments of the call, message references, decoded string literals) and on every term and
function call argument on its own. Addresses are also detected when defanged (`[.]`, `(at)`,
`hxxp`), written with fullwidth or look-alike characters, broken by invisible characters, or
touched by other characters (`evil.com_`, a letter of another script after the domain).

A two-label name ending in a common file extension (`file-01.pdf`, `notes.docx`) and not
followed by a path or port is read as a file name, so example file names can be translated.

## Approval manifest

```json
{
  "format": 1,
  "locale": "fr",
  "surface": "source-ui",
  "string": [
    {
      "class": "tier0",
      "key": "sui-mode-anonymous",
      "source_sha256": "...",
      "translation_sha256": "...",
      "translator": "t.one",
      "reviewers": ["r.one", "r.two"],
      "back_translation_by": "content.owner"
    }
  ]
}
```

`source_sha256` is the hash of the English message that was reviewed, `translation_sha256` that
of the translated message that was approved. `class` is an optional note for reviewers; the gate
takes the class from the English catalog and ignores it.

The file is strict JSON of at most 1 MiB. Comments, trailing commas, data after the closing brace,
unknown or repeated fields, `null` values and arrays in place of objects make the whole manifest
`bad-manifest`, as does a key listed twice. JSON has no comments, so the file carries no SPDX
header.

`--skeleton` writes a template with current hashes and empty identities, which approves
nothing. Hashes are SHA-256 (through `candor-core`) over the parsed message and every term
or message it references, so reformatting keeps an approval and any text change voids it.

| Class (`# @class` on the English message) | Needs | If missing or stale |
|---|---|---|
| `tier0` | translator, 2 other reviewers, back-translation check by someone other than the translator | locale disabled |
| `critical` | translator, 1 other reviewer | English fallback for that string |
| `legal` | translator, `legal_reviewer` | English fallback for that string |
| `ui` | nothing recorded | counts towards coverage only |

A message takes the strictest class of itself and of every term or message it references.
`legal` adds up with the other classes: a string marked `legal` and `critical` or `tier0` also
needs `legal_reviewer`.

A locale is enabled only with no error findings, every `tier0` string approved and at least
95 % of strings translated.

## Limits

- Not detected: addresses or numbers spelled out in words, spaced out (`example . com`) or
  written with letters (`555-CALL-NOW`); single digits; bare domains under internationalized
  TLDs that are not in the built-in list.
- A translation that writes a number the English message spells out, or converts it (another
  calendar or clock), is reported as an added number.
- The confusable table is a small subset of Unicode UTS #39.
- The length rule has no floor, so a very short English string leaves little room.
- A manifest records approvals but does not authenticate them. Its integrity comes from the
  reviewed, signed merge and release.
- Nothing at run time reads the gate result yet; `candor-source-ui` ships English only.
- `candor-safefs` cannot read a source tree by name, so `src/input.rs` and the report writer
  use `std::fs` with the per-line exceptions that `lint-safefs.sh` documents.
