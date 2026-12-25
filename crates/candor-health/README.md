<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
# candor-health

Library for the health agent and H-MON collector (C-25): 32 §5, IMPL-RM5 S7
(RM5-11), RM2-17, RM2-24. **Nothing here is wired into a binary, a systemd unit,
CI or a running service.** It has had no independent review.

## Modules

| Module | Content |
|---|---|
| `catalogue` | the 38 check ids of 32 §5.2, hosts, cadence, local-only results |
| `outcome` | closed status, code and bucket; which combinations each check may use |
| `bands` | numbers to bands and threshold states |
| `record` | the 32 §5.3 record and the `{"events":[..]}` batch (08 HE-02) |
| `collector` | strict decoder, certificate host role, rate limit, 30-day latest-result store |
| `schedule` | injected clock and jitter |
| `policy` | fail-closed actions, latching, alert routing |
| `daily` | one health band per ended UTC day (BE-073) |
| `agent` | the tick: run, act, push; `Transport` and `ActionSink` traits |
| `probe` | onion probe verdict (3 consecutive failures) behind `OnionFetch` |
| `local` | five checks, below |

## Fail-closed behaviour

A scheduled check with no implementation, or one that cannot run, reports FAIL
`CHECK_UNAVAILABLE`. With the checks in this crate alone, an intake agent
therefore stops the source web. That is intended. Actions are taken before the
push and do not depend on the collector. Findings of 34 F13 and an intrusion
alarm stay latched until `Agent::clear_latch`; "could not run" releases by
itself. An action names no channel, so the `ActionSink` must close every channel
it cannot rule out.

## Covered checks

| Check | Covers | Does not cover |
|---|---|---|
| `storage.disk_free` | `statvfs` band | |
| `tor.config_hash` | one torrc against a given digest; `%include`, unsafe file | verifying the template signature; defaults file, command-line options |
| `net.listeners` | TCP, UDP, UDP-Lite and raw IP sockets in the agent's network namespace | SCTP, DCCP, packet, ping (ICMP datagram) and Unix sockets; connected datagram and raw sockets; owning process (07 / 32 name `ss -ltnpx`); other namespaces |
| `perm.secrets` | owner, group, mode, file type of listed paths | parsing the Secret Placement Manifest; symlinked parent directories |
| `crypto.selftest` | `candor-core` KATs and RNG health in the agent's own copy | the KATs of the running services |

`tor.onion_reachable` has its verdict logic only.

## Not covered

- All other checks of 32 §5.2 (no implementation; they report unavailable).
  `bands` has the threshold functions for several of them.
- The IMPL-RM5 S7 host-introspection additions (`/proc/<pid>/status`, Landlock,
  sysctls, AppArmor, `tor --list-modules`, database role flags).
- mTLS push, the collector's listener and certificate parsing (a TLS dependency
  is not approved), the tor probe client, the service control behind
  `ActionSink`, alert delivery. The collector sends each distinct alert once per
  request; deduplication across requests is not done.
- Holding a daily band back across a clock jump: a wall clock that jumps forward
  releases the open day's band before the day ended (BE-073). The agent has no
  monotonic or independent time source to tell this from a real day change.
- Persistence: collector results, latches, unsent records and the open day are
  in memory. After a restart a latch is gone, and an action applied earlier is
  not released or re-applied unless a check asks for it again.
- Detecting a silent agent; a watchdog for a hung check.
- A wire form for the daily band (the specs define none).

## Choices where the specs differ or are silent

- Record schema: 32 §5.3, not the shorter one of 07 §5.11.
- `intake.queue_capacity` is never pushed and raises no alert off the host:
  BE-073 allows relay-backlog state only as a daily band.
- `storage.disk_free` bands are pushed, as 32 §5.2 and §5.3 show.
- `storage.disk_free` below 10 % free refuses all new submissions. This is
  stricter than 34: F7 keeps partial service (smaller size limits) from 80 % to
  95 % used and F6 refuses from 95 %. The closed bands cannot express 95 %, and
  the size limits of F7 are not built. Sources filling the spool can reach it.
- `keys.availability` FAIL (34 F5): the intake seals nothing (an unsealable
  Intake Routing Key affects every channel); the core closes channel intake.
- `tor.daemon` FAIL on the intake stops the source web ("intake shows
  unreachable", 32 §5.2), although 34 F1 says C-06 keeps running: if only the
  control socket fails, the onion may still be up.
- `keys.holder_loss` and every `governance.*` alert go to OVERSIGHT and the
  Channel Owner (32 §6). The "WARN to signers" of the Operator Statement has no
  route of its own.
- A batch the collector rejects is halved on later ticks until the refused
  record is alone, then that record is discarded and counted in `dropped`. A
  rejected daily band is discarded.
- Daily band labels are OK / DEGRADED / DOWN (20 §13, canonical per
  DECISIONS), not those of 24 §TEL or 16 §15.
- A config-checker exit of 20 or more stops the source web at once (34 F13), not
  only at the next start (32 §5.2).
- The onion probe runs every 15 ± 5 min (32 §5.2), not 16 §15's exponential
  10 min mean.
- Wire spellings of bands and codes other than `BAND_10_20` / `10-20` are this
  crate's.

## Migration note

`candor-support::selftest` has its own copy of the check ids and a different
spelling of details. A test keeps the ids equal. It should later re-export these
types; this crate does not depend on the support-bundle crate.
