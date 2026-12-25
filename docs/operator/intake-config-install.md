<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
# Place the intake host configuration (test hosts only)

This puts the files of `deploy/intake` on a Debian test host. It does not give you a working
intake: the Candor binaries the units start are not built. These steps have not been run on a
real host. The path table and the reasons behind each file are in `deploy/README.md`; open
items are in `deploy/SPEC-NOTES.md`.

## Before you start

- A throw-away host with no real data, root access, Linux 6.3 or later, tor 0.4.8 or later
  (`tor --list-modules` shows `pow: yes`) and PostgreSQL 16.
- No other PostgreSQL cluster on the host.
- This repository at the commit you want to test.

## Steps

Follow `deploy/README.md`, "Install order on a host", with the limits below.

1. Install `sysusers.d` and `tmpfiles.d`, then create the users and directories.

Command: create service users and directories.

```sh
systemd-sysusers && systemd-tmpfiles --create
```

2. Install `intake/nftables.conf` as `/etc/nftables.conf`. Fill only the sets `mon_hosts`,
   `admin_jump` and `core_relay`. Enable `nftables.service`. An empty set allows nothing.
3. Create the intake database cluster and move its statistics directory to RAM.

Command: create the cluster (run as `postgres`).

```sh
initdb -D /var/lib/postgresql/16/candor-intake --data-checksums -A reject -U postgres
```

Command: replace the statistics directory (run as root).

```sh
mv /var/lib/postgresql/16/candor-intake/pg_stat /root/pg_stat.initdb && ln -s /run/candor/intake-pg-stat /var/lib/postgresql/16/candor-intake/pg_stat
```

4. Install the PostgreSQL files. In `pg_hba.conf`, replace `candor_intake_TENANT` with your one
   intake database name. No tool here provisions that database.
5. Credentials: **stop here for the service secrets.** `deploy/intake/secret-placement.toml`
   lists them, but nothing in this tree generates them. Do not make up keys by hand.
6. Install the units, profile drop-ins (`intake/profiles/ce-single` or `ce-hardened`), AppArmor
   profiles, journald, `sysctl.d` and `coredump.conf.d` files. Write the relay socket drop-in as
   described in the comment in `candor-intake-store-relay.socket`.

Command: load the AppArmor profiles and kernel settings.

```sh
apparmor_parser -r /etc/apparmor.d/candor-* && sysctl --system
```

7. Mask what must not run and turn swap off. Also remove swap from `/etc/fstab`.

Command: mask units and disable swap.

```sh
systemctl mask tor.service tor@default.service systemd-coredump.socket && swapoff -a
```

8. Run the checks in [intake-config-check.md](intake-config-check.md).

## Do not

- Do not enable the Candor sockets or services, `tor@candor-intake` or the maintenance timers.
  The programs they start do not exist.
- Do not edit the check baseline, the manifest or a profile to make a check pass.
