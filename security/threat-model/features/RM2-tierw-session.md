<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Threat model: RM2-tierw-session (DRAFT, NOT APPROVED)

Status: DRAFT - NOT APPROVED
Feature-Id: RM2-tierw-session
Approvals: none (Security Lead: pending; Anonymity Reviewer: pending)
Scope-Paths: crates/candor-intake-web/ crates/candor-source-ui/

## 0. Scope and state
Server-rendered source web sessions (Tier W): request parsing, session table,
CSRF and leave tokens, per-circuit rate limits, response shaping, upload
relay to the sealer. Built as a library with tests. No daemon binary exists, so
the units in `deploy/intake/systemd/candor-intake-web.service` have nothing to
start.

- Parsing: `crates/candor-intake-web/src/http.rs`, `crates/candor-intake-web/src/proxy.rs`, `crates/candor-intake-web/src/multipart.rs`, `crates/candor-intake-web/src/form.rs`
- Routes: `crates/candor-intake-web/src/routes.rs#REGISTRY`
- State and tokens: `crates/candor-intake-web/src/session.rs`, `crates/candor-intake-web/src/token.rs#origin_ok`, `crates/candor-intake-web/src/ratelimit.rs`
- Timing: `crates/candor-intake-web/src/app.rs#floor_release`
- Hardening: `crates/candor-intake-web/src/hardening.rs#harden_process`

## 1. Data flow
```mermaid
flowchart LR
  subgraph Z-SRC
    tb[Tor Browser]
  end
  subgraph Z-NET
    tor[Tor network]
  end
  subgraph Z-INTAKE
    ctor[C-05 tor] -->|Unix socket, PROXY line with circuit id| web[C-06 web]
    web -->|CBOR over Unix socket| sealer[C-07 sealer]
    web -->|read ops only| store[C-08 store]
  end
  tb --> tor --> ctor
```

## 2. STRIDE per element
| Element | S | T | R | I | D | E |
|---|---|---|---|---|---|---|
| Browser request | forged session cookie: 256-bit `__Host-cs`, table keyed by its hash | request smuggling: strict HTTP subset in `http.rs` | not wanted for sources | no access log; no input reflection | head, form and upload caps; slowloris deadline | deny-by-default route registry |
| PROXY line | local process could forge circuit ids if it can open the socket | n/a | n/a | circuit id held as HMAC in RAM only | forged ids bypass per-circuit limits | socket permissions come from the unit files |
| Session table | session fixation: cookie issued at login only | CSRF token per session | none | RAM only; zeroize limits | eviction of longest idle at the cap | phase checks per route |
| Sealer and store calls | peer credential check on the server side | framed, bounded protocol | none | plaintext crosses this socket | unanswered seal is reported as no reply | web role cannot call relay or seal-only store ops |

## 3. LINDDUN per data flow
| Flow | Linkability | Identifiability | Non-repudiation | Detectability | Disclosure | Unawareness | Non-compliance |
|---|---|---|---|---|---|---|---|
| tor to web | circuit id links requests of one circuit, in RAM for the idle window | no source IP (onion service) | none stored | local observer of the host sees activity | plaintext visible to live root (ADR-004) | mode wording is in the UI catalogue | no log of request content by design |
| web to sealer | session handle links draft actions | passphrase passes through at login | none | process activity on the host | plaintext in two processes | source is told Tier W trusts the server | zeroize is best effort |
| web to browser | fixed cookie names | none | none | sizes are padded to classes | headers are fixed | no script needed | covered by wire tests |

## 4. Threat mapping
| Threat | Control in code | Gap |
|---|---|---|
| THR-001 | no TCP listener; `UnixListener` only | host-level tooling could still observe; AT-001 not built |
| THR-003 | response classes, login floor plus jitter | GET inbox and conversation pages have no timing floor |
| THR-006 | no script, no external resource, fixed headers | Tor Browser itself is trusted |
| THR-011 | no request timestamps persisted | process and socket timing visible to live root |
| THR-021 | route registry with audience and auth class | none known |
| THR-032 | size caps, one upload per session, per-circuit limits, tor PoW | a flood of new circuits can evict sessions and leave tokens |
| THR-047 | upload pieces are not stored by the web process | needs AT-001 and AT-046 on the real stack |
| THR-100 | login rate limit per circuit and uniform failure | global guessing budget rests on passphrase entropy |
| THR-103 | origin check against the configured onion name | cannot stop a phishing onion |

## 5. Compromise-drill increment
| Drill | What an adversary newly learns from this feature |
|---|---|
| AT-020 | Nothing, because the web process writes nothing to the database. |
| AT-021 | Nothing, because no web data reaches the case zone. |
| AT-022 | Nothing, because the process has no access log; fixed codes only. |
| AT-023 | Nothing, because no web event is exported. |
| AT-024 | All Tier W plaintext, passphrases and circuit groupings during the compromise window. |
| AT-025 | Nothing, because core never sees web sessions. |
| AT-026 | Nothing, because session state is RAM only. |
| AT-027 | Nothing, because no admin interface reaches session state. |
| AT-028 | Nothing, because recipient devices hold no web state. |
| AT-029 | A malicious web build can capture everything a Tier W source types and serve altered pages. |
| AT-030 | Health bands only, once a monitor exists; none is built. |
| AT-031 | A RAM snapshot holds live sessions, tokens and plaintext. |
| AT-032 | Nothing, because no vendor channel exists. |

## 5a. Inferential analysis
| Value (time, count or membership) | (i) timing correlation | (ii) intersection over visits | (iii) differencing | (iv) COI exclusion inference | Test |
|---|---|---|---|---|---|
| session idle and absolute timers (RAM) | no, not stored | no | no | no | AT-076 |
| login response floor | yes: a response slower than the floor can differ by outcome | no | no | no | AT-042 |
| rate-limit buckets per circuit (RAM) | no | no across visits: keyed by an HMAC of the circuit id under a per-process key, dropped after 10 idle minutes (`crates/candor-intake-web/src/ratelimit.rs#CIRCUIT_IDLE`), never stored | no | no | ST-079 |
| response size class | yes: class differs between pages | no, pages are not tied to identity on the wire | no | no | AT-046 |
| COI ticks in the draft form | no | no | no | yes if echoed or logged; none found in web code | AT-082 |

## 6. Canary markers and sinks
Markers: passphrase, message text, filename, cookie, CSRF token, circuit id, COI
tick labels. Sinks: S01, S03, S04, S12, S17, S18, S22, S23.

## 7. Abuse cases
- Malicious server (ADR-027, ADR-004): a modified web build reads Tier W input. Code in this repository cannot prevent it; Tier V and signed bundles are the answer and are not built.
- Malicious insider with host root (THR-018): same as above, plus RAM capture.
- Accused insider as investigator (THR-019, THR-020): no access path from this feature; COI ticks are chosen by the source and sealed by C-07.
- Flooder (THR-032, THR-033): many circuits to evict other sessions.

## 8. Tests
Existing: `crates/candor-intake-web/tests/http_security.rs#smuggling_corpus`,
`crates/candor-intake-web/tests/http_security.rs#csrf_matrix`,
`crates/candor-intake-web/tests/http_security.rs#route_registry_deny_by_default`,
`crates/candor-intake-web/tests/flow.rs#login_uniform_status_size_and_floor`,
`crates/candor-intake-web/tests/wire_bytes.rs#error_pages_exact_wire_bytes`,
`crates/candor-intake-web/tests/hardening.rs`, fuzz targets under `crates/candor-intake-web/fuzz`.

Missing: AT-001, AT-042 on the composed stack, AT-046, AT-076, ST-070.

## 9. Residual risks
- Tier W sources must trust the running server. A live root compromise reads what they type.
- Pre-session and leave tokens can be replayed for up to about 15 minutes.
- Release builds abort on panic, which ends all sessions.
- Zeroization is partial: copies in parsers, kernel socket buffers and the allocator may survive.
- Internal self-review only (`crates/candor-intake-web/SPEC-NOTES.md`). No independent audit.
