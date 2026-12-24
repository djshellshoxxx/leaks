<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Configuration reference

Source commit: `a320644`. Taken from the code and `deploy/`, not from the specs. Where a spec names a setting that isn't here, it isn't implemented.

The thing to know first: **there is no configuration file format.** The services have no binaries, so nothing loads a config file. Each library takes a Rust struct, and whoever writes the daemon has to build it. The exceptions are the sealer's four memory variables (parsed by the library) and the host files under `deploy/`.

## Environment variables

### Sealer

`deploy/intake/systemd/candor-sealer.service` sets these. They're decimal digits only, and a bad value stops start-up.

| Variable | Code accepts | Required | Unit file value |
|---|---|---|---|
| `CANDOR_SEALER_MEMORY_BUDGET_MIB` | 1 to 262144 | yes, unless insecure dev mode | 3840 |
| `CANDOR_SEALER_SESSION_UPLOAD_MIB` | 1 to 262144, not above the budget | yes, unless insecure dev mode | 768 |
| `CANDOR_SEALER_UPLOAD_SLOTS` | 1 to 65536 | no (default 512) | 512 |
| `CANDOR_SEALER_MAX_SESSIONS` | 1 to 65536 | yes in production | 512 |

`Sealer::new` also refuses to start when the combination is wrong: fewer upload slots than sessions (ADR-056), or a guaranteed slice (budget × `guaranteed_permille` / 1000, divided by `upload_slots`) below 1 MiB.

`deploy/tools/config-check.sh` checks those two as well, and is stricter than the code on the rest: slots 16 to 4096, sessions 16 to 65536, budget at most `MemoryMax` minus 1024 MiB, staging tmpfs at least as large as the budget, and per-session upload at most half the budget.

### Test-only

| Variable | Effect |
|---|---|
| `CANDOR_TEST_PG` | PostgreSQL socket directory. When unset, the live database tests return early and still report `ok`. |
| `CANDOR_TEST_PG_PORT` | port of the test cluster |
| `CANDOR_TEST_PG_SUPERUSER` | superuser name for both live suites (default `pgtest` for intake store, `pgcase` for case-db); both `pg-test.sh` scripts export it |
| `CANDOR_TEST_PG_LOG` | server log path, used to assert that no error line was written |
| `CANDOR_TEST_PG_PROFILE` | `intake` or `stock` cluster settings for the intake-store script |
| `CANDOR_SKIP_CT_TIMING=1` | skips the constant-time timing test |
| `CANDOR_REGEN_VECTORS=1` | regenerates test vectors |
| `PGBIN`, `PGUSER_OS` | read by the two `pg-test.sh` scripts |

`candor-memlock` also reads systemd's `LISTEN_PID`, `LISTEN_FDS` and `LISTEN_FDNAMES`.

## Sealer (`SealerConfig`)

Fields: `tenant_id` (16 bytes), `deployment_salt` (32 bytes), `suite`, `allowed_peer_uid`, `limits`, `chaff`, `directory_trust` (tenant id, organisation root public key, epoch origin day, minimum cosignatures, minimum external cosignatures), `enable_note_real`, `insecure_dev`. `Sealer::new` refuses to start on invalid values.

`Limits` defaults:

| Field | Default |
|---|---|
| `max_sessions` | 512 |
| `idle` / `absolute` | 20 min / 2 h |
| `argon_permits` / `argon_queue` / `argon_wait` | 4 / 32 / 30 s |
| `max_file_bytes` / `max_bundle_bytes` / `max_parts` | 4 GiB / 4 GiB / 20 |
| `memory_budget_bytes` / `guaranteed_permille` | 3840 MiB / 500 |
| `upload_slots` / `per_session_upload_bytes` | 512 / 768 MiB |
| `part_stall_timeout` | 120 s |
| `max_confirm_failures` / `max_phrase_generations` | 5 / 5 |
| `max_connections` | 128 |
| handshake / frame / idle / write timeouts | 5 s / 5 s / 120 s / 5 s |

`ChaffConfig` defaults (cover traffic): enabled, `mean_interval` 2 h (also the maximum), follow-up 300 per mille, delayed 500 per mille, account flush 15 min (range 1 min to 1 h), dummy rotation 50 per mille, signal share 30 per mille. Turning chaff off is only possible in insecure dev mode.

Linux 6.3 or newer is required (`MFD_NOEXEC_SEAL`).

## Source web (`WebConfig`)

| Field | Default | Bounds |
|---|---|---|
| `onion_host` | none | 56 base32 characters plus `.onion`; the only accepted `Host` |
| `onion_tls` | `false` | picks `http` or `https` for the accepted `Origin` |
| `tenant_id` | none | 16 bytes |
| `login_floor` | 3 s | 2 to 6 s |
| `max_file_bytes` | 512 MiB | up to 4 GiB |
| `max_files` | 20 | 1 to 32 |
| `global.requests_per_sec` / `global.sessions_per_hour` | 600 / 600 | |
| `site` | none | organisation label, deployment statements, banners, landing, status, channels (at most 64 categories each) |
| `manifest` | `None` | served byte for byte at `/.well-known/candor/manifest`; 404 when unset |

The configured passphrase word count must match the wordlist, or start-up fails.

These are compile-time constants in `crates/candor-intake-web/src/limits.rs` and can't be configured:

| Area | Values |
|---|---|
| HTTP | request line 4096 bytes, head 16 KiB, 50 headers, path 64, PROXY line 107 |
| Forms | 112 KiB body, 128 fields, short text 500 characters, long text 60,000 characters or 64 KiB, filename 255 |
| Timeouts | headers 10 s, body idle 60 s, form 120 s, write 120 s, upload 4 h total with 30 s grace and 1 KiB/s minimum |
| Capacity | 512 connections plus 512 overflow, 128 concurrent uploads, 10,000 sessions, 65,536 circuits |
| Sessions | idle 20 min, absolute 2 h, pre-session 15 min, 32 inbox entries |

## Intake store

| Struct | Fields and defaults |
|---|---|
| `DeadDropConfig` | `slots_per_day` 1 to 24, `per_slot` above 0, `max_pending` between `per_slot` and 100,000, `dummy_bucket_weights` (16 values, each at least 0.005, summing to 1); at most 128 published pages |
| `ServerConfig` | `web_uid`, `sealer_uid`, optional `relay_uid` (all different); connections web 64, sealer 16, relay 4; idle timeout 300 s, I/O timeout, per-operation deadline |

`PgIntakeStore::open` refuses superuser and `BYPASSRLS` logins, disabled guards and a schema that differs from the build.

## Case database

`CaseDb::open(options, role, max_connections)` with `role` one of `candor_case`, `candor_admin`, `candor_relay`, `candor_worker`, `candor_notify`, `candor_kd`, `candor_auth`, `candor_audit_w`, `candor_audit_r`, `candor_monitor`. The worker role gets a 10 minute statement timeout, the others 30 s. Audit reader and monitor are read-only. It refuses privileged logins, disabled guards, schema drift and unsafe session settings. No deploy files for the core zone exist.

## Audit log

Checkpoint timing under `CheckpointPolicy::DEFAULT` depends on the host role:

| Streams | Intake host | Other hosts |
|---|---|---|
| exact-time (such as `Sec`, `Sys`) | hourly | every 5 minutes |
| import slots | 00:00, 06:00, 12:00, 18:00 UTC | the same |

Intake is hourly because its timestamps are truncated to the hour (LOG-004), and the configured interval has no effect there. Elsewhere the interval must be between 1 s and 5 min, a whole number of seconds that divides an hour.

## Intake host files (`deploy/intake/`)

`deploy/README.md` has the layout, flows and install order. These files point at binaries that haven't been written (`candor-web`, `candor-sealer`, `candor-intake-store`, `candor-intake-maint`).

| File | What it sets |
|---|---|
| `torrc` | onion service v3 on port 80 to `/run/candor/source-web/http.sock`; no SOCKS or control port; 5 intro points, 32 streams, circuit id export (`haproxy`), proof of work (queue rate 250, burst 2500), intro DoS defence (25/s, burst 200), vanguards-lite, safe logging |
| `nftables.conf` | default drop. In: relay to 7443, admin jump hosts to 22. Out: the two tor users, the health user to the monitor on 8514, chrony. The `mon_hosts`, `admin_jump` and `core_relay` sets ship empty |
| `postgresql/candor-intake.conf` | Unix socket only (`/run/candor/intake-pg`), `wal_level=minimal`, no archive or WAL senders, no commit timestamps, no statistics tracking, autovacuum off, no statement logging |
| `postgresql/pg_hba.conf`, `pg_ident.conf` | peer auth only; `candor-istore`, `candor-imaint`, `candor-migrate` map to their database roles; everything else rejected |
| `sysusers.d`, `tmpfiles.d` | one system user per process, runtime and state directories |
| `systemd/` | service, socket, timer and mount units with sandboxing; the web unit has no network namespace and no stdout |
| `apparmor/`, `sysctl.d`, `journald`, `coredump.conf.d`, `resolv.conf` | host hardening |
| `secret-placement.toml` | the exact set of secret files allowed on the host, with owner and mode |

Unit memory and process limits:

| Unit | `MemoryMax` | `LimitMEMLOCK` | `TasksMax` |
|---|---|---|---|
| web | 1G | 1G | 256 |
| sealer | 6656M | 2G | 64 |
| intake store | 1G | 512M | 256 |

The sealer also gets two encrypted credentials, `sealer_signing_key` and `argon2_salt`; the store gets `routing_key`, `batch_signing_key` and `relay_tls_key`.

### Profiles

| Profile | Sealer `MemoryMax` | Staging tmpfs |
|---|---|---|
| `ce-single` | 6656M | 4G, 65,536 inodes |
| `ce-hardened` | 10752M | 8G, 131,072 inodes |

Staging is owned by `candor-sealer`, mode 0700, `noswap`.

## Checker tools

| Tool | Arguments | Exit |
|---|---|---|
| `deploy/tools/config-check.sh` | `--dir`, `--host`, `--root`, `--profile ce-single\|ce-hardened`, `--only tor,nft,pg,units,journald,kernel,dns,apparmor,host,blobrate`, `--pg-db`, `--blob-root`, `--blob-mib` (64 to 1024, default 256), `--blob-min-rate` (default 50), `--work-base`, `--emit-baseline`, `-q` | 0 all OK, 30 any failure, 2 usage |
| `deploy/tools/check-placement.sh` | `--manifest`, `--flags`, `--mode`, `--root` | 0, 30 or 2 |
| `deploy/tools/build-safe-read.sh` | `--print-digest` | installs `deploy/tools/candor-safe-read` (build directory `deploy/.build/`) |

## Core zone, desk, operations

Nothing to configure. There are no binaries or deploy files. `crates/candor-relay/policy/core-relay.nft` is an example firewall policy for a relay that doesn't exist yet.
