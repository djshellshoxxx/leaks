<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Check the intake host configuration

Two scripts exist: `config-check.sh` (configuration) and `check-placement.sh` (where secret
files are). Both refuse to report success when they cannot check.

## Build the file reader

`config-check.sh` runs a small compiled reader and compares it with a digest pinned in
`config-check.manifest`. Build it on a build machine with the toolchain of
`rust-toolchain.toml` (no network is used), not on the intake host.

Command: build the reader and print its digest.

```sh
deploy/tools/build-safe-read.sh --print-digest
```

If the digest differs from the `candor-safe-read` line in
`deploy/tools/config-check.manifest`, `config-check.sh` stops with exit 30 and runs no check.
Do not edit the manifest to get past this. Report it.

## Check a tree (before copying it to a host)

Run as root. Needs `jq`, `tor`, `nft`, `unshare`, `setpriv`, `systemd-analyze`, `sha256sum`,
`dd` and `timeout`. A missing tool is a failure.

Command: check the shipped files for one profile.

```sh
deploy/tools/config-check.sh --dir deploy/intake --profile ce-single
```

Use `--profile ce-hardened` for that profile.

## Check an installed host

Copy `config-check.sh`, `config-check.baseline`, `config-check.manifest` and
`candor-safe-read` to `/usr/lib/candor/tools/`. This also needs `apparmor_parser` and the
PostgreSQL 16 server programs. Not yet run on a real host.

Command: check the installed configuration.

```sh
/usr/lib/candor/tools/config-check.sh --host
```

Once the intake database exists, add `--pg-db candor_intake_<name>`; a running server checked
without it fails. The `blobrate` section writes 256 MiB of zeros to the blob volume and
removes them.

## Check secret placement

Copy `check-placement.sh` to `/usr/lib/candor/tools/` and `intake/secret-placement.toml` to
`/usr/share/candor/manifests/intake.toml`.

Command: scan the whole host.

```sh
/usr/lib/candor/tools/check-placement.sh --mode full
```

On a test host set up with [intake-config-install.md](intake-config-install.md) this reports
missing entries and exits 30, because the required secrets cannot be created yet. That result
is correct.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | All checks passed |
| 30 | At least one check failed |
| 2 | Wrong usage, missing or unreadable input, or no check selected |

With `--root DIR` (an offline image), checks that need a running system are reported as SKIP.
Such a run does not replace a `--host` run.

## For developers

`deploy/tests/validate.sh` tests the checks themselves (root; see `deploy/README.md`,
"Validation"). It skips steps whose tool is absent, so read the SKIP lines.
