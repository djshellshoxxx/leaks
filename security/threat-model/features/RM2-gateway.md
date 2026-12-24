<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Threat model: RM2-gateway (DRAFT, NOT APPROVED)

Status: DRAFT - NOT APPROVED
Feature-Id: RM2-gateway
Approvals: none (Security Lead: pending; Anonymity Reviewer: pending)
Scope-Paths: deploy/intake/ deploy/tools/ crates/candor-safe-read/

## 0. Scope and state
The intake host: C-tor onion service, firewall, systemd units, kernel and
journal settings, config check. Configuration only; nothing here was tested on a
running intake host, and the service binaries the units name do not exist.

- Onion service: `deploy/intake/torrc#HiddenServicePoWDefensesEnabled`, `deploy/intake/systemd/tor@candor-intake.service`
- Firewall: `deploy/intake/nftables.conf#counter input_dropped`
- Keys: `deploy/intake/secret-placement.toml`
- Checks: `deploy/tools/config-check.sh`, `deploy/tools/check-placement.sh`, `deploy/tests/validate.sh`, `crates/candor-safe-read/src/lib.rs`
- Deviations: `deploy/SPEC-NOTES.md`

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
    ctor[C-05 tor] --> sock[web Unix socket]
  end
  subgraph Z-CORE
    relay[C-09 relay] -->|TCP 7443 pull| relaysock[relay socket unit]
  end
  subgraph Z-ADM
    admin[admin jump] -->|ssh on mgmt| sshd
  end
  subgraph Z-SOC
    mon[monitor hosts] --- ntp[NTP and health]
  end
  tb --> tor --> ctor
```

## 2. STRIDE per element
| Element | S | T | R | I | D | E |
|---|---|---|---|---|---|---|
| Onion service | stolen key impersonates the site | unit and torrc checked by config check | n/a | location disclosure by misconfiguration or egress | PoW and intro defences; stream cap | tor runs as its own user in a sandbox |
| Firewall | source address rules for relay and admin | ruleset is a file on disk | n/a | tor egress to public addresses is open by design | default drop | n/a |
| Host access | ssh from admin jump only | root can change anything | host audit not built yet | little is logged, so host forensics are weak | n/a | unit hardening limits services |
| Config check | runs on host files | reads through safe-read without following symlinks | report only | may read key file metadata | n/a | run by an administrator |

## 3. LINDDUN per data flow
| Flow | Linkability | Identifiability | Non-repudiation | Detectability | Disclosure | Unawareness | Non-compliance |
|---|---|---|---|---|---|---|---|
| source to tor | guard and circuit properties of Tor | no source IP reaches the host | none | a local network observer sees Tor use | onion transport is encrypted | source guidance is in the UI and docs | service output discarded |
| relay to intake | fixed schedule by design (not built) | core host identity only | relay requests signed (library) | link traffic visible on the site network | TLS not built | n/a | n/a |
| admin and monitor | admin actions are attributable | staff identified | audit of admin actions not built | health traffic patterns | SOC sees bands only | n/a | n/a |

## 4. Threat mapping
| Threat | Control in code | Gap |
|---|---|---|
| THR-004 | padding classes in web responses | circuit padding rests on Tor |
| THR-005 | vanguards-lite on every profile (`deploy/intake/torrc#ADR-049`) | by decision there is no full vanguards layer |
| THR-044 | key generated on host, mode 0600 | backup of the onion key is a copy to protect; no rotation tooling |
| THR-104 | default-drop firewall, private network for services | tor itself needs public egress |
| THR-001 | no clearnet listener; no web access log | host capture tools are not prevented |
| THR-032 | PoW, intro DoS limits, stream caps | parameters untested under load |
| THR-035 | config check gate | gate not run in CI against a real host |
| THR-043 | NTP only to monitor hosts | no independent time check in the services |
| THR-103 | onion address published by the clearnet site (not built) | phishing onions |

## 5. Compromise-drill increment
| Drill | What an adversary newly learns from this feature |
|---|---|
| AT-020 | Nothing, because the gateway writes no database rows. |
| AT-021 | Nothing, because it is intake only. |
| AT-022 | Nothing, because service stdout and stderr are discarded (`deploy/SPEC-NOTES.md#D-28`). |
| AT-023 | Nothing, because nothing is exported. |
| AT-024 | Onion private key, live circuits, ability to impersonate the site. |
| AT-025 | Intake address on the relay link and relay firewall rules. |
| AT-026 | Onion key from the secrets backup set, if decrypted. |
| AT-027 | Host configuration and, with root, the onion key. |
| AT-028 | Nothing, because recipient devices hold no gateway secrets. |
| AT-029 | A malicious tor package or config can expose location or traffic. |
| AT-030 | Monitor sees health bands and NTP traffic timing. |
| AT-031 | Disk and RAM snapshot yields onion key and live state. |
| AT-032 | Nothing, because no vendor channel exists. |

## 5a. Inferential analysis
| Value (time, count or membership) | (i) timing correlation | (ii) intersection over visits | (iii) differencing | (iv) COI exclusion inference | Test |
|---|---|---|---|---|---|
| direct journal or syslog writes by a service (volatile, 24 h) | yes if a write is caused by a source; journald stamps to the microsecond | no | no | no | AT-040 |
| nftables named drop counters (`input_dropped`, `output_dropped`, `forward_dropped`; always on) | no: they count dropped packets, not accepted source traffic | no | no: the design reads them as a boolean since the last check; root can read the raw counts | no | AT-080 |
| monitor health samples | yes: load changes follow submissions | yes over time | yes across sample windows | no | AT-080 |
| onion descriptor publication | no, set by tor | no | no | no | AT-058 |

## 6. Canary markers and sinks
Markers: onion address, onion key bytes, circuit ids. Sinks: S03, S04, S05, S09,
S13, S17, S21.

## 7. Abuse cases
- Malicious insider with admin access (THR-018): enables tor debug logging or a packet capture. Config check would flag torrc drift only if run.
- Accused insider (THR-019, THR-020): takes the intake offline to block reports.
- Malicious server (ADR-027): a look-alike onion serves altered pages; see THR-103.
- Network adversary: floods introduction points.

## 8. Tests
Existing: `deploy/tests/validate.sh` (local, not in CI), `crates/candor-safe-read/src/lib.rs`.

Missing: ST-120 run in CI on a built image, AT-052, AT-058, a test host that applies the ruleset and units.

## 9. Residual risks
- Onion services do not hide activity from an adversary who watches the host or both ends.
- Root on the host controls the onion identity.
- Nothing here was validated on a deployed system.
