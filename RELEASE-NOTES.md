# Release notes

## clifr 0.7.0 (pre-release), 2026-12

The present as well as the past: `clifr --now` shows the system as it is, `clifr events --follow` prints events as they happen. And a much cheaper hourly merge.

### Install or upgrade from the repository

apt, dnf and zypper bring this version to everyone who set up the [repository](https://github.com/jlruedab/clifr/blob/master/install.md#from-the-repository). The recording and `/etc/clifr/clifrd.yml` stay.

### Downloads

| File | What |
|---|---|
| x86_64: [`clifrd_0.7.0_amd64.deb`](https://github.com/jlruedab/clifr/releases/download/v0.7.0/clifrd_0.7.0_amd64.deb), [`clifrd-0.7.0-1.x86_64.rpm`](https://github.com/jlruedab/clifr/releases/download/v0.7.0/clifrd-0.7.0-1.x86_64.rpm)<br>arm64: [`clifrd_0.7.0_arm64.deb`](https://github.com/jlruedab/clifr/releases/download/v0.7.0/clifrd_0.7.0_arm64.deb), [`clifrd-0.7.0-1.aarch64.rpm`](https://github.com/jlruedab/clifr/releases/download/v0.7.0/clifrd-0.7.0-1.aarch64.rpm) | the recorder: a static Go binary, the systemd unit, the sos plugin |
| x86_64: [`clifr_0.7.0_amd64.deb`](https://github.com/jlruedab/clifr/releases/download/v0.7.0/clifr_0.7.0_amd64.deb), [`clifr-0.7.0-1.x86_64.rpm`](https://github.com/jlruedab/clifr/releases/download/v0.7.0/clifr-0.7.0-1.x86_64.rpm)<br>arm64: [`clifr_0.7.0_arm64.deb`](https://github.com/jlruedab/clifr/releases/download/v0.7.0/clifr_0.7.0_arm64.deb), [`clifr-0.7.0-1.aarch64.rpm`](https://github.com/jlruedab/clifr/releases/download/v0.7.0/clifr-0.7.0-1.aarch64.rpm) | the query tool (needs glibc 2.28 or later) |
| [`SHA256SUMS`](https://github.com/jlruedab/clifr/releases/download/v0.7.0/SHA256SUMS), [`SHA256SUMS.asc`](https://github.com/jlruedab/clifr/releases/download/v0.7.0/SHA256SUMS.asc) | checksums, and their signature |

Check the download before installing, with the same release key as before ([`KEYS`](https://raw.githubusercontent.com/jlruedab/clifr/v0.7.0/KEYS), fingerprint `2AD0 6804 EA2D 2396 1971  79AC 6336 C307 D721 2C5F`):

```sh
gpg --import KEYS                       # once: the release key, from the repository
gpg --verify SHA256SUMS.asc SHA256SUMS  # must say "Good signature"
sha256sum -c --ignore-missing SHA256SUMS
```

### Upgrading from 0.6.1

```sh
sudo apt install ./clifrd_0.7.0_amd64.deb ./clifr_0.7.0_amd64.deb       # Debian, Ubuntu
sudo dnf install ./clifrd-0.7.0-1.x86_64.rpm ./clifr-0.7.0-1.x86_64.rpm  # RHEL, Rocky, Alma
sudo zypper install --allow-unsigned-rpm ./clifrd-0.7.0-1.x86_64.rpm ./clifr-0.7.0-1.x86_64.rpm  # openSUSE
```

- The recording's format is the same (schema 21): 0.6.0, 0.6.1 and 0.7.0 read each other's recordings.
- clifrd's service now has a local socket for `--now` and `--follow`, `/run/clifr/live.sock` (root and the `clifr` group). It opens no network port. `live_socket: off` in `clifrd.yml` turns it off; remove that line before going back to 0.6.1 or older, which refuses settings it does not know.
- If you changed `/etc/clifr/clifrd.yml`, apt asks what to do with it, as the packaged file has a new comment: keep yours. dnf and zypper keep it by themselves.
- `clifr events` prints more lines than before: see `unit` below.
- From 0.5.0 or older, read "Upgrading" of 0.6.0 (and of the versions after yours) below first. The versions between need not be installed.
- Tested in virtual machines with Rocky Linux 8, AlmaLinux 9 and 10, Ubuntu 22.04 and 24.04, Debian 13, openSUSE Leap 16 and Tumbleweed (x86_64): the upgrade from 0.6.1, back to it and again; the service, the eBPF self-test in three modes, the end-to-end test and the ground truth (43 of 43 checks in each). Also the direct upgrade from 0.1.0 (Rocky Linux 8) and from 0.4.0 (AlmaLinux 9): the older part of the recording gives the same answers after the upgrade's hour is merged.
- The arm64 packages: the upgrade from 0.6.1, the service, `--now`, `events --follow` and the eBPF self-test in three modes in an emulated Ubuntu 24.04 VM; installed in Rocky Linux 8, without the service. Not tested on arm64: the ground truth, long recordings and the cost.

### What's new

- **`clifr --now "COMMAND"`** shows the present: clifrd takes a sample, writes it to disk at once and clifr shows it. Every recorded command that takes a moment works, and `--now --since T` is a range that ends now. On the recorded host only, as root or a member of the `clifr` group; at most one sample every 10 s. See the user guide, "Time".
- **`clifr events --follow`** prints events as they happen: process starts and exits, OOM kills, mounts, systemd units, clifrd's warnings, and TCP connections with `--type tcp`. `--since T` prints the past first and goes on without a gap. Same place and same users as `--now`.
- `clifr events` has two new types. `unit` (systemd units that change state) is shown by default, so `events` prints more lines than in 0.6: `--type` selects. `tcp` (connections opened and closed) is shown only with `--type tcp`.
- The hourly merge of the recording's files takes about a tenth of the CPU it took, and clifrd's CPU guard leaves out most of the memory cleanup that the merge causes.

**Fixed:**
- After an upgrade from an older clifrd that records less, above all 0.1.0, the hour of the upgrade was merged with 0 for what the older version had not recorded: `iotop` showed no I/O in that hour, `atop` no idle threads, and the lines that say so were gone. Such an hour now keeps its separate files until it expires. An hour already merged this way by an earlier upgrade stays as it is.
- A process could be recorded twice, the first time without its end: when it ended while clifrd was taking a sample, when a busy machine delivered its exit late, or when two of its threads ended together. Rare: 13 of 9,651 in a test where a process ended every 5 ms.
- `events` left out the exit of a process whose parent had not collected it yet (a zombie), and `life` showed it as still running.
- `clifr info` and `clifr verify` ignored `--tz` and `CLIFR_TZ`.

## clifr 0.6.1 (pre-release), 2026-12

Packages for arm64, a repository for apt, dnf and zypper, openSUSE, and a fix for failed commands recorded without all their arguments.

### Install or upgrade from the repository

New: apt, dnf and zypper can install clifr and keep it up to date. The [installation guide](https://github.com/jlruedab/clifr/blob/master/install.md#from-the-repository) has the commands for each distribution. If you installed downloaded packages before, add the repository and install again: it upgrades them, and the recording and `/etc/clifr/clifrd.yml` stay.

### Downloads

| File | What |
|---|---|
| x86_64: [`clifrd_0.6.1_amd64.deb`](https://github.com/jlruedab/clifr/releases/download/v0.6.1/clifrd_0.6.1_amd64.deb), [`clifrd-0.6.1-1.x86_64.rpm`](https://github.com/jlruedab/clifr/releases/download/v0.6.1/clifrd-0.6.1-1.x86_64.rpm)<br>arm64: [`clifrd_0.6.1_arm64.deb`](https://github.com/jlruedab/clifr/releases/download/v0.6.1/clifrd_0.6.1_arm64.deb), [`clifrd-0.6.1-1.aarch64.rpm`](https://github.com/jlruedab/clifr/releases/download/v0.6.1/clifrd-0.6.1-1.aarch64.rpm) | the recorder: a static Go binary, the systemd unit, the sos plugin |
| x86_64: [`clifr_0.6.1_amd64.deb`](https://github.com/jlruedab/clifr/releases/download/v0.6.1/clifr_0.6.1_amd64.deb), [`clifr-0.6.1-1.x86_64.rpm`](https://github.com/jlruedab/clifr/releases/download/v0.6.1/clifr-0.6.1-1.x86_64.rpm)<br>arm64: [`clifr_0.6.1_arm64.deb`](https://github.com/jlruedab/clifr/releases/download/v0.6.1/clifr_0.6.1_arm64.deb), [`clifr-0.6.1-1.aarch64.rpm`](https://github.com/jlruedab/clifr/releases/download/v0.6.1/clifr-0.6.1-1.aarch64.rpm) | the query tool (needs glibc 2.28 or later) |
| [`SHA256SUMS`](https://github.com/jlruedab/clifr/releases/download/v0.6.1/SHA256SUMS), [`SHA256SUMS.asc`](https://github.com/jlruedab/clifr/releases/download/v0.6.1/SHA256SUMS.asc) | checksums, and their signature |

Check the download before installing, with the same release key as before ([`KEYS`](https://raw.githubusercontent.com/jlruedab/clifr/v0.6.1/KEYS), fingerprint `2AD0 6804 EA2D 2396 1971  79AC 6336 C307 D721 2C5F`):

```sh
gpg --import KEYS                       # once: the release key, from the repository
gpg --verify SHA256SUMS.asc SHA256SUMS  # must say "Good signature"
sha256sum -c --ignore-missing SHA256SUMS
```

### Upgrading from 0.6.0

```sh
sudo apt install ./clifrd_0.6.1_amd64.deb ./clifr_0.6.1_amd64.deb       # Debian, Ubuntu
sudo dnf install ./clifrd-0.6.1-1.x86_64.rpm ./clifr-0.6.1-1.x86_64.rpm  # RHEL, Rocky, Alma
sudo zypper install --allow-unsigned-rpm ./clifrd-0.6.1-1.x86_64.rpm ./clifr-0.6.1-1.x86_64.rpm  # openSUSE
```

- The recording's format is the same (schema 21): 0.6.0 and 0.6.1 read each other's recordings, and either clifrd can be installed over the other. Nothing changes in `clifrd.yml` or the unit.
- From 0.5.0 or older, read "Upgrading" of 0.6.0 (and of 0.5.0) below first.
- Tested in virtual machines with Rocky Linux 8, AlmaLinux 9 and 10, Ubuntu 22.04 and 24.04, Debian 13, openSUSE Leap 16 and Tumbleweed: the upgrade from 0.6.0, back to it and again; the service, the eBPF self-test in three modes, the end-to-end test and the ground truth (43 of 43 checks in each).

### What's new

**arm64 packages**: `.deb` (`arm64`) and `.rpm` (`aarch64`), for glibc 2.28 or later as the x86_64 ones. They are tested less: in an emulated Ubuntu 24.04 VM (the service, recording at the full level, the eBPF self-test in three modes) and, without the service, in Rocky Linux 8. Built from source, the unit tests and the end-to-end test pass on Ubuntu 22.04 and 24.04. Not tested on arm64: the ground truth, long recordings and the cost. Raspberry Pi OS (Trixie, kernel 6.18) is recorded by sampling only: its kernel has neither BTF nor the proc connector, so processes and connections that start and end between two samples are lost.

**openSUSE Leap 16 and Tumbleweed**: installed with zypper, recorded at the full level with SELinux enforcing. clifr prints as their own tools do (`--style opensuse-leap-16`, `opensuse-tumbleweed`, chosen by itself for a recording made there): `df` with devtmpfs, GNU coreutils' `who` and `uptime`, `wtmpdb`'s `last`; for Tumbleweed (snapshot 20261225) also its newer `w`, `ps auxf`, `netstat -s`, `-i` and `-ie`, and `lsof`. Not followed there: the columns of `atop` 2.13 and the new lines of `lscpu` and `lsmem`.

**Fixed:**
- **Failed commands with an empty argument lost the rest of their arguments**: `prog "one arg" "" three` was recorded as `prog "one arg"` (`clifr execsnoop -x`). Seen on RHEL 8 and 9, Ubuntu 22.04 and 24.04, Debian 13 and openSUSE Leap 16 (kernels 4.18 to 6.12), not on RHEL 10 or on Linux 7. Commands that started were not affected. Existing recordings stay as they are: the missing arguments were never stored.
- **clifrd said "proc connector" where the kernel sends no process events.** On a kernel with neither BTF nor the proc connector (Raspberry Pi OS), the log, `clifrd doctor` and `clifr info` named it as the source although no event ever came. They now say that there are none: processes that start and end between two samples are missed.
- **UDP sockets were missing, without a warning, where the kernel cannot list them over netlink** (built without `CONFIG_INET_UDP_DIAG`, as Raspberry Pi OS). clifrd now reads them from `/proc/net/udp` and `udp6`.
- Without BTF, `clifrd doctor` and the log give the reason once, not once per variant of the eBPF programs.
- `clifrd --test-ebpf` reported a false failure ("oom kill: victim and its RSS") on openSUSE Leap 16 and Tumbleweed: its limit left out the pages of the clifrd binary itself. The recorded value was right.

## clifr 0.6.0 (pre-release), 2026-12

`clifr nethogs`: which process used the network, how much and on which device, at a past moment or over a period.

### Downloads

| File | What |
|---|---|
| [`clifrd_0.6.0_amd64.deb`](https://github.com/jlruedab/clifr/releases/download/v0.6.0/clifrd_0.6.0_amd64.deb), [`clifrd-0.6.0-1.x86_64.rpm`](https://github.com/jlruedab/clifr/releases/download/v0.6.0/clifrd-0.6.0-1.x86_64.rpm) | the recorder: a static Go binary, the systemd unit, the sos plugin |
| [`clifr_0.6.0_amd64.deb`](https://github.com/jlruedab/clifr/releases/download/v0.6.0/clifr_0.6.0_amd64.deb), [`clifr-0.6.0-1.x86_64.rpm`](https://github.com/jlruedab/clifr/releases/download/v0.6.0/clifr-0.6.0-1.x86_64.rpm) | the query tool (needs glibc 2.28 or later) |
| [`SHA256SUMS`](https://github.com/jlruedab/clifr/releases/download/v0.6.0/SHA256SUMS), [`SHA256SUMS.asc`](https://github.com/jlruedab/clifr/releases/download/v0.6.0/SHA256SUMS.asc) | checksums, and their signature |

Check the download before installing, with the same release key as before ([`KEYS`](https://raw.githubusercontent.com/jlruedab/clifr/v0.6.0/KEYS), fingerprint `2AD0 6804 EA2D 2396 1971  79AC 6336 C307 D721 2C5F`):

```sh
gpg --import KEYS                       # once: the release key, from the repository
gpg --verify SHA256SUMS.asc SHA256SUMS  # must say "Good signature"
sha256sum -c --ignore-missing SHA256SUMS
```

### Upgrading from 0.5.0

```sh
sudo apt install ./clifrd_0.6.0_amd64.deb ./clifr_0.6.0_amd64.deb       # Debian, Ubuntu
sudo dnf install ./clifrd-0.6.0-1.x86_64.rpm ./clifr-0.6.0-1.x86_64.rpm  # RHEL, Rocky, Alma
```

- **Upgrade clifr wherever you read recordings**, not only on the recorded hosts. 0.6.0 records schema 21 (0.5.0: schema 20), and an older clifr refuses a newer recording ("recorded by a newer clifrd … update clifr"), a bundle or `--host` included.
- **The existing recording stays readable.** It has no per-process traffic from before the upgrade: there `clifr nethogs` says so and stops.
- **clifrd records each process's TCP traffic from the upgrade on**, without any change to `clifrd.yml`. `tcp_traffic: false` under `collectors:` (or `--tcp-traffic=false`) turns it off. It needs no new capability, no new eBPF hook and no change to the unit.
- **Going back to 0.5.0**: first `sudo systemctl stop clifrd && sudo clifrd unprotect`, while 0.6.0 is still installed, then install clifrd 0.5.0. If you added `tcp_traffic` to your `clifrd.yml`, delete the line (0.5.0 refuses settings it does not know). Keep clifr 0.6.0 to read the recording: it reads both versions' data. clifrd 0.5.0 neither expires the two new tables (`d80f73ea` and `a4e82025` in `/var/lib/clifr`) nor can unprotect them: after the `unprotect` you can delete those two directories.
- From 0.4.0 or older, read "Upgrading" of 0.5.0 below too: clifrd now protects its files against deletion.

### What's new

**`clifr nethogs`**: each process's TCP traffic, sent and received, per network device:

```sh
clifr --at "2026-12-22 14:30" "nethogs"                       # kB/s over the sample interval before that moment
clifr --since 14:00 --until 15:00 "nethogs -v 3 -d 60"        # MB since 14:00, a screen a minute
clifr --since 14:00 --until 15:00 "nethogs -t -v 2"           # nethogs's trace lines, in bytes
```

- It prints as the recorded host's nethogs does, from 0.8.5 (RHEL 8) to 0.8.8 (RHEL 10, Debian 13), with `-t`, `-v`, `-s`, `-l`, `-b`, `-a`, `-d`, `-c`, `-P` and device names; 0.8.5 has fewer options.
- **Short connections count too.** clifrd takes the kernel's own counters of each connection, at the process samples and once more when it closes. nethogs often finds a short connection's process already gone and puts its traffic under `unknown TCP`: in one test it did so with a script's 50 connections, which clifr put on the script.
- Checked against the real nethogs on the desktop and in six virtual machines (Rocky Linux 8, AlmaLinux 9 and 10, Ubuntu 22.04 and 24.04, Debian 13): every process within 10%, every screen laid out the same. `clifr verify` now makes this comparison as well.
- Where reading the counters keeps taking over 15 ms, clifrd reads them less often, to keep its cost down: with 40,000 connections, at every fourth or fifth sample. The totals stay exact; a long-lived connection's traffic can then show in a later interval, and a header line says so.

**A `nethogs` pane in `clifr tui`**, after `iotop`: the traffic of each process at the cursor.

**The man pages are complete**: `man clifr` has the help of every command (it had 17 of 57), and `man clifrd` explains the access tokens of `--serve`.

**Fixed:**
- `clifrd token --help` printed its help and then failed with an "unknown" error and exit status 1.

**Documentation:** the user guide is also [a web page](https://jlruedab.github.io/clifr/). The README now gives the eBPF programs' own run time at the busy load (see "What it costs").

### Tested on

| Distribution | Kernel | How |
|---|---|---|
| Ubuntu 26.04 | 7.0 | the development desktop, bare metal: daily use, the benchmarks |
| Ubuntu 24.04 | 6.8 | KVM virtual machine |
| Ubuntu 22.04 | 5.15 | KVM virtual machine |
| Debian 13 | 6.12 | KVM virtual machine |
| Rocky Linux 8.10 | 4.18 (cgroup v1) | KVM virtual machine, SELinux enforcing |
| AlmaLinux 9.9 | 5.14 | KVM virtual machine, SELinux enforcing |
| AlmaLinux 10.3 | 6.12 | KVM virtual machine, SELinux enforcing |

In each virtual machine, updated to its distribution's current packages, the packages (snapshots of the release commit's code, 2026-12-23) pass the installed-service checks, eBPF in all three program modes, the end-to-end test, the ground-truth test (43 of 43 checks), the network features (`--metrics`, `--serve`, TLS) and the sos plugin: 23 of 23 checks on Rocky 8, AlmaLinux 9 and 10 (with SELinux), 21 of 21 on Ubuntu and Debian.

In each of them also, with the packages: the upgrade from the published 0.5.0 (its recording still reads, and the traffic recorded from then on shows in `clifr nethogs`), then the way back to clifrd 0.5.0 with clifr 0.6.0 reading both parts, and `clifr verify --integrity` over all of it.

### What it costs

At the busy-server benchmark (80,000 PostgreSQL transactions a second, 40,000 connections), the new traffic recording adds **0.07 point of one core**: 2.31% with it, 2.24% without (2026-12-22, three pairs of runs; in one of them the run with it was left out, as the hourly compaction fell in it). Memory averages 305–315 MiB with it and 302–305 without, at most 359 against 341 MiB. What clifrd writes to disk did not change measurably; on the development desktop the two new tables take a few KB an hour.

These figures are the recorder's own. The eBPF programs run inside the observed processes' system calls and are charged to them: 0.85% of one core at the same load, in the one run that measured it (2026-11-20, before this release).

### Known limitations

As in 0.5.0 and before (below), and:
- `clifr nethogs` shows TCP in the host's own network namespace only: no UDP, no forwarded traffic, no containers with their own network.
- Packet sizes are estimated from the connections' payload and segment counts: within 1% on the transfers measured, but large uploads through a network card's segmentation offload came out about 4.5% high.
- Per-process traffic needs clifrd's eBPF TCP events: with `--tcp sample`, or where eBPF is not available, it is not recorded.

## clifr 0.5.0 (pre-release), 2026-12

An accidental `rm -rf` no longer takes the recording with it, and clifr prints as the tools of Debian 13 and RHEL 10 do.

### Downloads

| File | What |
|---|---|
| [`clifrd_0.5.0_amd64.deb`](https://github.com/jlruedab/clifr/releases/download/v0.5.0/clifrd_0.5.0_amd64.deb), [`clifrd-0.5.0-1.x86_64.rpm`](https://github.com/jlruedab/clifr/releases/download/v0.5.0/clifrd-0.5.0-1.x86_64.rpm) | the recorder: a static Go binary, the systemd unit, the sos plugin |
| [`clifr_0.5.0_amd64.deb`](https://github.com/jlruedab/clifr/releases/download/v0.5.0/clifr_0.5.0_amd64.deb), [`clifr-0.5.0-1.x86_64.rpm`](https://github.com/jlruedab/clifr/releases/download/v0.5.0/clifr-0.5.0-1.x86_64.rpm) | the query tool (needs glibc 2.28 or later) |
| [`SHA256SUMS`](https://github.com/jlruedab/clifr/releases/download/v0.5.0/SHA256SUMS), [`SHA256SUMS.asc`](https://github.com/jlruedab/clifr/releases/download/v0.5.0/SHA256SUMS.asc) | checksums, and their signature |

Check the download before installing, with the same release key as before ([`KEYS`](https://raw.githubusercontent.com/jlruedab/clifr/v0.5.0/KEYS), fingerprint `2AD0 6804 EA2D 2396 1971  79AC 6336 C307 D721 2C5F`):

```sh
gpg --import KEYS                       # once: the release key, from the repository
gpg --verify SHA256SUMS.asc SHA256SUMS  # must say "Good signature"
sha256sum -c --ignore-missing SHA256SUMS
```

### Upgrading from 0.4.0

```sh
sudo apt install ./clifrd_0.5.0_amd64.deb ./clifr_0.5.0_amd64.deb       # Debian, Ubuntu
sudo dnf install ./clifrd-0.5.0-1.x86_64.rpm ./clifr-0.5.0-1.x86_64.rpm  # RHEL, Rocky, Alma
```

- **You can no longer simply delete the files in `/var/lib/clifr`**, not even as root: `rm` says `Operation not permitted` (see "The recording survives" below). This is on after the upgrade without any change to `clifrd.yml`. To delete files yourself, stop clifrd and run `sudo clifrd unprotect`; `protect_files: false` turns the protection off. Removing the package does what it did before.
- **The service has one more capability**, `CAP_LINUX_IMMUTABLE`, which the protection needs. If you replaced the unit's `CapabilityBoundingSet=` in a drop-in (as for eBPF on RHEL 8), add it there. Without it clifrd logs a warning and records unprotected; if the recording already has protected files, it does not start and says what to do.
- **Going back to 0.4.0**: first `sudo systemctl stop clifrd && sudo clifrd unprotect`, then install 0.4.0, delete the `protect_files` line if your `clifrd.yml` still has it (0.4.0 refuses settings it does not know), and start clifrd. Without `unprotect`, 0.4.0 cannot delete the protected files and the recording grows past its limits.
- **Recordings have the same format** (schema 20): clifr 0.4.0 reads those of 0.5.0, and the other way round.

### What's new

**The recording survives an accidental `rm -rf`.** clifrd marks each file it has finished immutable, as `chattr +i` does, and its integrity log append-only; the kernel then refuses to delete or change it. clifrd clears the mark itself just before it merges or expires a file.
- Tested by running `sudo rm -rf --no-preserve-root /` on Debian 13 (ext4) and AlmaLinux 10 (XFS, SELinux enforcing): the recording's files were the only ones left on the root file system, every one passed `clifr verify --integrity`, and `clifr execsnoop` showed the `rm`, the `sudo` before it and the user.
- It protects against accidents, not against an intruder: root can clear the marks. What clifrd has not written yet (at most 5 minutes by default) is lost if the machine stops before the next write. A file still being written cannot be marked: if an `rm -rf` deletes it, clifrd writes it again.
- It needs a file system with immutable files: ext4, XFS and Btrfs have them (Btrfs not tested), NFS does not. `sudo clifrd doctor` says whether it is possible; where it is not, clifrd logs it and records without it.
- The user guide has [the details](https://github.com/jlruedab/clifr/blob/v0.5.0/userguide.md#protecting-the-recording-from-an-accidental-rm).

**Debian 13 and RHEL 10**: clifr prints as their versions of the tools do (`--style debian-13`, `rhel-10`; chosen by itself for a recording made there), checked against the real tools on Debian 13 and AlmaLinux 10.3:
- `uname -a`, `-p` and `-i`, `df` (lists `udev` or `devtmpfs`), and user names in `atop -v`, on both. atop's on RHEL 10 follows from its version, not from a comparison.
- `who` on Debian 13, which has no `utmp`: from systemd-logind, with the terminal of an ssh session found as its `who` finds it. 225 of 225 outputs the same.
- `w` and `uptime` on RHEL 10: 39 of 39 outputs the same.
- `lsipc`, `lsmem -b` and `htop` on RHEL 10.
- For `who` and `w`, clifrd records a little more about session terminals; for older recordings clifr leaves the value out and a header line says so.

**`ip -d link` and `ip -d address` print the settings of each interface type**: bridges, bonds, VLANs, VXLANs, macvlans, macvtaps and tun/tap devices, and the ports of a bridge or bond. So clifr can tell whether spanning tree was on, which port of a bond was active or which VLAN an interface had at that moment.
- clifrd has recorded them since 0.1.0: they show in older recordings too.
- Each distribution's version of `ip` prints its own set of fields, and clifr follows it. Compared with the real `ip` on Ubuntu 22.04 and 24.04, Debian 13, Rocky Linux 8, AlmaLinux 9 and 10, with about 50 interfaces on each: every line the same, but for timers and counters that moved in between.
- Other types (GRE, SIT, VRF and so on) still show only their name.

**`clifr verify` also compares `netstat -i` and `netstat -ie`.** Not under the packaged service, whose sandbox would make the real `netstat` leave out the addresses; run clifrd by hand with `--verify-every` for them.

**Fixed:**
- **A failed write stopped clifrd**, unless the disk was full: an I/O error, a read-only file system, or an `rm -rf` that deleted a file while clifrd was writing it ended the recorder, and systemd restarted it into the same failure, losing what it held each time. Now clifrd keeps recording into memory and tries again every minute, as it did for a full disk (guard events `write_failed`, `write_ok`).
- **The rows held while writes fail had no limit** (a full disk filled by something else, and now any failure): about 2 MiB more memory a minute on a desktop at a 5-second interval, until the unit's memory limit killed clifrd. They may now grow about 64 MiB; then clifrd drops them, which leaves a gap that a `write_failed` guard event names, and keeps the processes and connections that ended meanwhile. Rows still held when clifrd stops make it exit with an error, in the journal.
- **An `rm -rf` while clifrd was writing could lose that write** (up to one flush, every table: once in the multi-day run's 46): the files of a write are not protected until they are in place. clifrd now writes them again from memory.
- **`ip route` left out a route** when two differed only in their source address (two addresses with the same network address, or `ip route append … src …`). Both were recorded: older recordings show them too.
- **`ip address` listed an address added while clifrd was running in the wrong place** (last, until the next hourly copy of the addresses), and so `netstat -ie` could show the wrong one of several. Now it is where the kernel puts it, in older recordings too. Two IPv6 addresses of the same scope added at almost the same moment can still be swapped until then.
- **`clifr verify --integrity` without permission to read the checksum logs** said that the files were written before there was a log, and exited with status 0. It now says what it could not read and exits with status 1.
- **Known vulnerabilities in Go and in libraries**: both programs are built with Go 1.27.5 and newer versions of the compression and cryptography libraries; `govulncheck` finds none (2026-12-14). clifrd's files keep their format and size. Building from source needs Go 1.26 or newer.
- **An upgrade of the .rpm restarted clifrd with the old unit**: changes to the unit took effect only at the next restart. This upgrade already does it right.
- `ip -d link` and `ip address` of Ubuntu 24.04 are printed as its iproute2 6.1 does (spacing; no `proto`, no IPv4 GSO and GRO sizes). Ubuntu 22.04's 5.15 on a newer kernel likewise, from its source code, not compared on such a host.
- `systemd-cgls` escapes control characters and backslashes in command lines as systemd does, in UTF-8 and other locales.

### Tested on

| Distribution | Kernel | How |
|---|---|---|
| Ubuntu 26.04 | 7.0 | the development desktop, bare metal: daily use, the benchmarks |
| Ubuntu 24.04 | 6.8 | KVM virtual machine |
| Ubuntu 22.04 | 5.15 | KVM virtual machine |
| Debian 13 | 6.12 | KVM virtual machine (new) |
| Rocky Linux 8.10 | 4.18 (cgroup v1) | KVM virtual machine, SELinux enforcing |
| AlmaLinux 9.9 | 5.14 | KVM virtual machine, SELinux enforcing |
| AlmaLinux 10.3 | 6.12 | KVM virtual machine, SELinux enforcing (new) |

In each virtual machine, updated to its distribution's current packages, the packages (snapshots of the release commit's code, 2026-12-15) pass the installed-service checks, eBPF in all three program modes, the end-to-end test, the ground-truth test (43 of 43 checks), the network features (`--metrics`, `--serve`, TLS) and the sos plugin: 23 of 23 checks on Rocky 8, AlmaLinux 9 and 10 (with SELinux), 21 of 21 on Ubuntu and Debian. On AlmaLinux 10 the ground-truth test first counted 2 lost eBPF events of 26,421 (the kernel does not run a tracing program while another one runs on that CPU; seen twice before) and passed when run again. Two checks were added for this release: clifrd without the new capability refuses to start on a protected recording and changes nothing (Debian 13, AlmaLinux 10), and after a write failure long enough for clifrd to drop the rows it held it writes again once the file system is writable, with the moments after the gap complete (the desktop).

The upgrade from 0.4.0, an `rm -rf` of the recording, `clifrd unprotect` and the way back to 0.4.0 were run with the packages on Debian 13, AlmaLinux 10 and Rocky 8.

A multi-day run with protection on, 45 hours (2026-12-13 10:24 to 2026-12-15 07:48 UTC), under a mixed load and with a write every minute: Debian 13 keeping 2 hours, AlmaLinux 10 capped at 20 MB and sealed. Every hour an `rm -rf` of the recording and `clifr verify --integrity` (46 of each, every check passed), a restart every 3 hours (15) and a `kill -9` every 8 hours (6); no finished file ever lost its mark, and merging and expiry went on through it. One `rm -rf` of the 46 came while clifrd was writing, on Debian 13, and deleted that minute's files before they were in place: that, and two faults found while fixing it, are fixed in this release (below). The run used a build from before those fixes.

### What it costs

At the busy-server benchmark (80,000 PostgreSQL transactions a second; batch of 2026-12-15 with this release's recorder, file protection on): **2.2% of one core** (2.17% in each of the three runs), about 293 MiB of memory on average, 333 MiB at most, PostgreSQL's p99 latency within noise (+1 µs). The same as 0.4.0: protecting the files costs nothing measurable.

### Known limitations

As in 0.4.0 and before (below), and:
- Protected files lose their mark when copied or restored from a backup; clifrd sets it again at its next start.

## clifr 0.4.0 (pre-release), 2026-12

Five BCC tools over a period: `execsnoop`, `tcpconnect`, `tcpaccept`, `tcptracer` and `tcpretrans`, from what clifrd records. Smaller recordings, and `ss`, `lsof` and the verification closer to the real tools.

### Downloads

| File | What |
|---|---|
| [`clifrd_0.4.0_amd64.deb`](https://github.com/jlruedab/clifr/releases/download/v0.4.0/clifrd_0.4.0_amd64.deb), [`clifrd-0.4.0-1.x86_64.rpm`](https://github.com/jlruedab/clifr/releases/download/v0.4.0/clifrd-0.4.0-1.x86_64.rpm) | the recorder: a static Go binary, the systemd unit, the sos plugin |
| [`clifr_0.4.0_amd64.deb`](https://github.com/jlruedab/clifr/releases/download/v0.4.0/clifr_0.4.0_amd64.deb), [`clifr-0.4.0-1.x86_64.rpm`](https://github.com/jlruedab/clifr/releases/download/v0.4.0/clifr-0.4.0-1.x86_64.rpm) | the query tool (needs glibc 2.28 or later) |
| [`SHA256SUMS`](https://github.com/jlruedab/clifr/releases/download/v0.4.0/SHA256SUMS), [`SHA256SUMS.asc`](https://github.com/jlruedab/clifr/releases/download/v0.4.0/SHA256SUMS.asc) | checksums, and their signature |

Check the download before installing, with the same release key as before ([`KEYS`](https://raw.githubusercontent.com/jlruedab/clifr/v0.4.0/KEYS), fingerprint `2AD0 6804 EA2D 2396 1971  79AC 6336 C307 D721 2C5F`):

```sh
gpg --import KEYS                       # once: the release key, from the repository
gpg --verify SHA256SUMS.asc SHA256SUMS  # must say "Good signature"
sha256sum -c --ignore-missing SHA256SUMS
```

### Upgrading from 0.3.0

```sh
sudo apt install ./clifrd_0.4.0_amd64.deb ./clifr_0.4.0_amd64.deb       # Debian, Ubuntu
sudo dnf install ./clifrd-0.4.0-1.x86_64.rpm ./clifr-0.4.0-1.x86_64.rpm  # RHEL, Rocky, Alma
```

- **Upgrade clifr wherever you read recordings**, not only on the recorded hosts. 0.4.0 records schema 20 (0.3.0: schema 16), and an older clifr refuses a newer recording ("recorded by a newer clifrd … update clifr"), a bundle or `--host` included.
- **The existing recording stays readable.** The part recorded by 0.3.0 has no replaced execs (see `execsnoop` below): there `execsnoop` shows each process's last exec only, and a header line says so. It has no failed execs, exec CPUs or retransmits either (see "clifrd records more" below).
- **clifrd attaches new eBPF programs** (see "clifrd records more"): fexit programs on the `execve` and `execveat` system calls (where fexit is not available, the `syscalls` tracepoints of both), and the `tcp_send_loss_probe` function (fentry, else a kprobe). Each is optional: where one cannot be attached, clifrd records without it. `clifrd doctor` lists them. If your security policy lists the kernel hooks a monitoring agent may use, add these.
- **The recording grows with TCP retransmits**: about 15 bytes each, at most 1,000 a second (`--event-budget-retransmits`, `event_budget.retransmits` in clifrd.yml; above it they are only counted, in an `events_shed` guard event). A server that retransmits ten segments a second adds about 13 MB a day.

### What's new

**`clifr execsnoop`, `tcpconnect`, `tcpaccept`, `tcptracer`, `tcpretrans`**: BCC's tools over `--since`/`--until`, as the recorded host's BCC release prints them (0.36 on RHEL 9, 0.29 on Ubuntu 24.04, 0.25 on RHEL 8, 0.18 on Ubuntu 22.04; Ubuntu 26.04's 0.35 prints as 0.36):
- `execsnoop`: one line per exec, including each exec a later exec of the same process replaced: `sh -c 'exec env X=1 prog'` gives three lines, as execsnoop prints them. clifrd now records those replaced execs (until now only a process's last exec was kept).
- `tcpconnect`: every connection that sent a SYN, refused ones too; `-c` counts them per destination.
- `tcpaccept`: every connection a process accepted.
- `tcptracer`: connects that were established (C), accepts (A) and the applications' closes (X), with the network namespace (`-v`, `-N`).
- `tcpretrans`: every TCP retransmit, tail loss probes too with `-l`, the sequence number with `-s`, counts per flow with `-c`. Only for what this release's clifrd records (schema 18): older recordings counted retransmits per connection only.
- Most options work (`-T`, `-t`, `-x`, `-U`, `-C`, `-q`, `-M`, `-u`, `-n`, `-l`, `-P`, `-p`, `-L`, `-4`, `-6`, `-c`, `-v`, `-N`, `--max-args`); DNS names (`-d`) are not recorded and are refused.
- BCC's `--cgroupmap` and `--mntnsmap` read a BPF map of a live tracer; clifr's `--cgroup PATH`, `--mntns INODE` and `--container NAME` filter `execsnoop`, `tcpconnect`, `tcpaccept` and `tcptracer` by the recorded cgroups and mount namespaces instead (a short-lived process by its parent's). Checked against BCC with pinned maps in Alma 9 and Ubuntu 24.04: the same lines.
- `execsnoop -x` adds the execs that failed (`-2`: no such file), `-C` the CPU each exec ran on: both from what clifrd records from this release on (see "clifrd records more"); for older recordings a header line says there are none.
- Checked against BCC's own output in Rocky 8, Alma 9 and Ubuntu 22.04/24.04 virtual machines: every `tcpconnect`, `tcpaccept` and `tcptracer` line the same, every failed exec of `execsnoop -x` and every CPU of `-C` too; every `tcpretrans` line and `-c` table in Rocky 8 and Alma 9 (BCC's tcpretrans does not compile on the Ubuntu VMs). `execsnoop` differs in a last exec's trailing empty arguments (lost, as `ps` loses them) and where BCC itself failed to read an argument. `tcpaccept`'s time is when the connection was established (accept() usually returns microseconds later), and COMM is the process's name where BCC shows the thread's. `tcptracer` prints its lines in time order (BCC's come as its per-CPU buffers deliver them).

**clifrd records more** (schema 18), for `execsnoop -x`/`-C`, `tcpretrans` and `netstat -ie`:
- **Failed execs**: each `execve` that returned an error, with the error, the file name tried and the arguments as BCC's execsnoop reads them (at most 20, then `...`). A command run through a `PATH` search fails once per directory before it runs: on a desktop with a long `PATH`, Python's `subprocess` of a missing command made 70 failed execs. They count in the process event budget.
- **The CPU of each exec.**
- **TCP retransmits and tail loss probes**: time, connection, socket state, the process running when it was sent (usually none: a timer) and the segment's sequence number. clifrd already counted retransmits per connection; now it keeps each one.
- **The network cards' interrupt and memory range** (`IFLA_MAP`, ifconfig's `device` line) and the kernel's order of IPv6 addresses (`/proc/net/if_inet6`).

**Also new:**
- **Two more tabs in `clifr tui`**: `systemd-cgls` (processes by service, session and container, cut to the pane's width) and `lslocks`, after `systemctl`, so the number keys of the others stay the same.
- **`clifr netstat -i [-a]`**: net-tools' interface table at a moment (MTU, packets, errors, drops, overruns, flags), from the interfaces clifrd already records; Ubuntu 22.04's narrower layout too.
- **`clifr netstat -ie`**: the same interfaces in ifconfig's format (addresses, hardware address and type, queue length, byte counts, the `device` line), in the units of the recorded host's net-tools (Ubuntu's KB and MB, RHEL's KiB and MiB). Checked against net-tools in Rocky 8, Alma 9, Ubuntu 22.04 and 24.04 and on a desktop with dummy, tun, ipip, sit, gre, veth and bridge interfaces: every line the same but the packet counts that moved since the sample. For recordings before this release the IPv6 addresses come in `ip address`'s order and there is no `device` line, and a header says so.
- **Smaller recordings**: `proc_samples`, the largest table, is written sorted by process and time, which compresses better: 15.0 bytes a row instead of 28.2 on the development desktop. The files clifrd reads whole (sysctl, modules, slabinfo, cpuinfo, interrupts and others) are written in full once an hour instead of every 5 minutes, with only the changed, added and removed lines in between (a lock taken or released no longer copies all of `/proc/locks`): 54% less for them, about 12% of a desktop recording (schema 20). A crash still loses only the last unwritten minutes.
- **`lsof`** shows packet sockets (`pack`), raw sockets (`raw`, `raw6`), dma-buf files and namespace files as lsof 4.99 does, IPv4-mapped addresses as IPv4, and a locked file's lock letter after its mode (`3uW`: a write lock on the whole file; `w`, `r`, `R`), from the recorded `/proc/locks`, for any recording since schema 9. Checked on the desktop: all 87 locked descriptors the same as lsof's.
- **`ss`** shows a connection's bound device (`addr%if`: `SO_BINDTODEVICE`, a VRF) for every connection, not only those a keyframe saw, and an orphaned connection as TIME-WAIT once the peer's FIN arrives (it stayed FIN-WAIT-2).
- **Hourly compaction also runs at a high load**: it was put off while the heap was above half the memory guard, so on a busy server no hour was compacted. Compaction adds about 1 point of one core in the hour it runs on the benchmark's busy load (2.27% to 2.99% on average over 75 minutes).
- **`clifr SUBCOMMAND --help`** prints help: `clifr verify --help` ran the whole verification.
- **Post-quantum key exchange in web configuration files**: `curve_preferences` (`--metrics-tls-config`, `--serve-tls-config`) accepts `X25519MLKEM768`, the hybrid of X25519 and ML-KEM-768. Without `curve_preferences` clifrd already uses it, as do clifr and clifrd with the self-signed certificate (Go's TLS default, checked with openssl 3.5 and a Go client); a list without it turns it off, which was the only choice until now.

**Fixed:**
- After a clock step (NTP correcting the clock after boot), the start times of processes recorded by a later clifrd run were moved by the step a second time: `ps` START and atop's `-v` start times could be a second early.
- When clifrd stopped shortly after the kernel's TCP event buffer overflowed (a connection flood), connections whose close was among the lost events were recorded as open until the stop. clifrd now reads the sockets once more at shutdown in that case and closes the ones already gone.
- `ss --since --list` printed every connection twice when clifrd restarted within the range; the same could happen in `ss`, `netstat`, `lsof -i` and `oom`.
- A TIME-WAIT socket was shown for 60 s after connections the kernel had aborted with a reset (Chrome's, on a desktop: nearly every inferred time-wait).
- An interface or block device removed while clifrd was stopped was still listed by `ip link`, `ip address`, `netstat -i` and `lsblk` for up to six minutes after clifrd started again (twice, if one of the same name had been created meanwhile).
- `clifr diff` with `netstat -s` printed one moment's statistics instead of a comparison; it now says to use `nstat` (and the same for the new `-i`).
- With `CLIFR_SINCE` set, `--at` on the command line stopped clifr ("use either --at or --since/--until"), and so did `clifr diff --at A --at B`; a time on the command line now replaces the variables of the other form. `CLIFR_AT` is new: the default moment.
- `lslocks` printed "(unknown)", the exited process's PID and only a mount point for a lock whose process had exited while a child kept the file open (`flock FILE COMMAND` once `flock` is gone); it now shows the process that holds it and the file, as util-linux 2.40 and later do. On Ubuntu 24.04 (util-linux 2.39.3) such a lock and an OFD lock are now printed as its lslocks prints them ("(unknown)", "(undefined)"), not with the holder it does not look for.
- `clifr verify` counted a locked file whose size grew between clifrd's read and the real `lslocks` (atop's process accounting file, on Ubuntu) as one line missing and one extra, and every line once the size widened the column; the size is now compared apart, as a value that changed in the meantime.
- `clifr verify` set aside differences it should not count: atop's kernel worker names, its missing process accounting, network cards atop cannot see in clifrd's sandbox, and atop's start times within a second.

**Documentation:** the user guide has a fourteenth use case, a filesystem that suddenly becomes read-only (an ext4 error remount the mount table does not show), reproduced in a VM; the README says how generative AI is used in the project.

### Tested on

| Distribution | Kernel | How |
|---|---|---|
| Ubuntu 26.04 | 7.0 | the development desktop, bare metal: daily use, the benchmarks |
| Ubuntu 24.04 | 6.8 | KVM virtual machine |
| Ubuntu 22.04 | 5.15 | KVM virtual machine |
| Rocky Linux 8.10 | 4.18 (cgroup v1) | KVM virtual machine, SELinux enforcing |
| AlmaLinux 9.8 | 5.14 | KVM virtual machine, SELinux enforcing |

In each virtual machine the packages (snapshots of the release commit's code, 2026-12-09) pass the installed-service checks, eBPF in all three program modes, the end-to-end test, the ground-truth test (43 of 43 checks), the network features (`--metrics`, `--serve`, TLS) and the sos plugin: 23 of 23 checks on Rocky 8 and Alma 9 (with SELinux), 21 of 21 on Ubuntu. On Alma 9 one TLS check first failed: the test asked for metrics before clifrd's first sample after a restart (5-7 s; 0.3.0 the same); the test now waits for it, and passed three times. The new tools were compared with the real ones as each section above says.

### What it costs

At the busy-server benchmark (80,000 PostgreSQL transactions a second; batch of 2026-12-07 with this release's recorder, schema 18): **2.2% of one core** (2.20 and 2.21% in the runs without compaction), about 295 MiB of memory on average, 337 MiB at most, every point of the scaling matrix within the 2% budget, PostgreSQL's p99 latency 2 µs higher (1.4%). Compaction now also runs at that load: about 3% of one core averaged over the hour in which it runs. The benchmark's load makes no retransmits and few failed execs, so their recording costs only what the new programs cost when attached. On the development desktop: 0.46% of one core, 87 MiB, about 23 MiB of disk a day (0.3.0: 28).

### Known limitations

As in 0.3.0 and before (below), and:
- `tcpretrans` and `execsnoop -x`/`-C` need a recording made by this release's clifrd; older parts of a recording have none, and a header line says so.
- DNS names (`tcpconnect -d`) are not recorded.
- BCC's `tcpretrans` does not compile on the Ubuntu 22.04 and 24.04 test VMs, so `clifr tcpretrans` was compared with it on Rocky 8 and Alma 9 only.

## clifr 0.3.0 (pre-release), 2026-11

`clifr tui`: browse a recording in the terminal to find the moment first, then see any tool at it. clifr is still a **working prototype**: tested in virtual machines and on one desktop, not yet on a production server.

### Downloads

| File | What |
|---|---|
| [`clifrd_0.3.0_amd64.deb`](https://github.com/jlruedab/clifr/releases/download/v0.3.0/clifrd_0.3.0_amd64.deb), [`clifrd-0.3.0-1.x86_64.rpm`](https://github.com/jlruedab/clifr/releases/download/v0.3.0/clifrd-0.3.0-1.x86_64.rpm) | the recorder: a static Go binary, the systemd unit, the sos plugin |
| [`clifr_0.3.0_amd64.deb`](https://github.com/jlruedab/clifr/releases/download/v0.3.0/clifr_0.3.0_amd64.deb), [`clifr-0.3.0-1.x86_64.rpm`](https://github.com/jlruedab/clifr/releases/download/v0.3.0/clifr-0.3.0-1.x86_64.rpm) | the query tool (needs glibc 2.28 or later) |
| [`SHA256SUMS`](https://github.com/jlruedab/clifr/releases/download/v0.3.0/SHA256SUMS), [`SHA256SUMS.asc`](https://github.com/jlruedab/clifr/releases/download/v0.3.0/SHA256SUMS.asc) | checksums, and their signature |

Check the download before installing, with the same release key as before ([`KEYS`](https://raw.githubusercontent.com/jlruedab/clifr/v0.3.0/KEYS), fingerprint `2AD0 6804 EA2D 2396 1971  79AC 6336 C307 D721 2C5F`):

```sh
gpg --import KEYS                       # once: the release key, from the repository
gpg --verify SHA256SUMS.asc SHA256SUMS  # must say "Good signature"
sha256sum -c --ignore-missing SHA256SUMS
```

### Upgrading from 0.2.0

```sh
sudo apt install ./clifrd_0.3.0_amd64.deb ./clifr_0.3.0_amd64.deb       # Debian, Ubuntu
sudo dnf install ./clifrd-0.3.0-1.x86_64.rpm ./clifr-0.3.0-1.x86_64.rpm  # RHEL, Rocky, Alma
```

- **Upgrade clifr wherever you read recordings**, not only on the recorded hosts. 0.3.0 records schema 16 (0.2.0: schema 15), and an older clifr refuses a newer recording ("recorded by a newer clifrd … update clifr"), a bundle or `--host` included.
- **The existing recording stays readable.** The only new values are a virtual machine's memory balloon; they are missing for the part recorded by 0.2.0.

### What's new

**`clifr tui`**: a window of the recording in the terminal (the last hour by default, or `--since`/`--until`, up to everything kept):
- a timeline of CPU, memory, load, I/O pressure, the number of processes and forks per second, with OOM kills, boots, logins and logouts, failed and restarting units, memory balloon changes and gaps marked;
- a cursor moved sample by sample, a timeline column at a time or to a time you type, to the next or previous event, or played; `z` and `Z` zoom in and out;
- a pane at the cursor with `top`, `ps`, `ss`, `lsof`, `free`, `vmstat`, `iostat`, `events`, `oom`, `df`, `mpstat`, `iotop`, `pstree`, `dmesg`, `w`, `containers` or `systemctl`, filtered with a regular expression (`/`);
- marks A and B, compared as `clifr diff` does, side by side or one above the other;
- without `--until`, the window follows the clock and shows what clifrd writes as it comes, locally or with `--host`.

The [user guide](https://github.com/jlruedab/clifr/blob/v0.3.0/userguide.md#browsing-a-window-clifr-tui) describes the screen and the keys, and the [demo video](https://www.youtube.com/watch?v=OEtYb0B2fYE) shows it.

**Also new:**
- **`clifr oom` says what ran out**: the whole machine, a memory cgroup (a container, a pod, `MemoryMax=`: with its limit and usage, and that cgroup's largest processes instead of the machine's), a cpuset or a memory policy. The kill is a table row with PPID, user and RSS.
- **`clifr events`** prints a table (time, event, PID, PPID, user, exit status, lifetime, sender, command); **`--signal[=KILL,TERM]`** keeps only the exits a signal caused: what was killed and by whom in one command.
- **Memory balloons**: in a virtual machine, `free` and `vmstat` say when the hypervisor took memory back or returned it (virtio and VMware; all balloon drivers on Linux 6.14+), and the tui marks it.
- **The pager**: Home/End and PgUp/PgDn move within a single page.

**Fixed:**
- After a reboot, `life`, `events` and `containers` could shift the next boot's start times by the time between the boots (taken for a clock step), showing starts in the future and some processes twice.
- `ps --changes` and `clifr diff` could show every process as gone and new between two samples: start times moved by a millisecond of clock jitter.
- A subcommand's options (`--csv-raw`, `--integrity`, `--seal-key`, `--seal-anchor`) given with a tool command were ignored; they are refused now.

**Security** (from a review of the whole code base):
- clifr's own secrets (a seal verification key, a `--serve` token) are masked in recorded command lines whatever the redaction patterns; `clifr verify` warns when the key is given on the command line (`@FILE` instead).
- `clifrd --data-dir` as root creates the directory before checking it, so another user cannot plant it in between.
- The sos plugin collects only `/etc/clifr/clifrd.yml`, not the directory (web configurations, TLS keys).
- `--serve` and `--metrics` limit connections, delayed bad-token requests and bcrypt checks, so clients that never authenticate cannot take the recorder's memory or CPU.
- `clifr export` guards CSV cells against formula injection (`--csv-raw` writes them as recorded).
- `clifr --host http://HOST` is refused unless HOST is a loopback address (the token would cross the network in clear).

### Tested on

| Distribution | Kernel | How |
|---|---|---|
| Ubuntu 26.04 | 7.0 | the development desktop, bare metal: daily use, the benchmarks |
| Ubuntu 24.04 | 6.8 | KVM virtual machine |
| Ubuntu 22.04 | 5.15 | KVM virtual machine |
| Rocky Linux 8.10 | 4.18 (cgroup v1) | KVM virtual machine, SELinux enforcing |
| AlmaLinux 9.8 | 5.14 | KVM virtual machine, SELinux enforcing |

In each virtual machine the packages (snapshots of the release commit's code, 2026-11-29) pass the installed-service checks, eBPF in all three program modes, the end-to-end test, the ground-truth test (43 of 43 checks), the network features (`--metrics`, `--serve`, TLS) and the sos plugin: 23 of 23 checks on Rocky 8 and Alma 9 (with SELinux), 21 of 21 on Ubuntu. `clifr tui` was used on the desktop's own recording, three days at a time.

### What it costs

The recorder is unchanged but for the balloon counters (three more values a system sample), so the costs are 0.2.0's: at the busy-server benchmark (80,000 PostgreSQL transactions a second), **2.2% of one core**, about 290 MiB of memory on average, 330 MiB at most. `clifr tui` runs on the machine where you read the recording, not in the recorder.

### Known limitations

As in 0.2.0 and 0.1.0 (below), and:
- The tui's PROCS row counts the processes each sample read: processes that started and exited between two samples are not in it (FORKS counts every process started).
- The tui needs a terminal; `NO_COLOR` turns its colors off.

## clifr 0.2.0 (pre-release), 2026-11

Ten more tools, who killed a process, and the rest of vmstat's and iostat's options. clifr is still a **working prototype**: tested in virtual machines and on one desktop, not yet on a production server.

### Downloads

| File | What |
|---|---|
| [`clifrd_0.2.0_amd64.deb`](https://github.com/jlruedab/clifr/releases/download/v0.2.0/clifrd_0.2.0_amd64.deb), [`clifrd-0.2.0-1.x86_64.rpm`](https://github.com/jlruedab/clifr/releases/download/v0.2.0/clifrd-0.2.0-1.x86_64.rpm) | the recorder: a static Go binary, the systemd unit, the sos plugin |
| [`clifr_0.2.0_amd64.deb`](https://github.com/jlruedab/clifr/releases/download/v0.2.0/clifr_0.2.0_amd64.deb), [`clifr-0.2.0-1.x86_64.rpm`](https://github.com/jlruedab/clifr/releases/download/v0.2.0/clifr-0.2.0-1.x86_64.rpm) | the query tool (needs glibc 2.28 or later) |
| [`SHA256SUMS`](https://github.com/jlruedab/clifr/releases/download/v0.2.0/SHA256SUMS), [`SHA256SUMS.asc`](https://github.com/jlruedab/clifr/releases/download/v0.2.0/SHA256SUMS.asc) | checksums, and their signature |

Check the download before installing, with the same release key as 0.1.0 ([`KEYS`](https://raw.githubusercontent.com/jlruedab/clifr/v0.2.0/KEYS), fingerprint `2AD0 6804 EA2D 2396 1971  79AC 6336 C307 D721 2C5F`):

```sh
gpg --import KEYS                       # once: the release key, from the repository
gpg --verify SHA256SUMS.asc SHA256SUMS  # must say "Good signature"
sha256sum -c --ignore-missing SHA256SUMS
```

### Upgrading from 0.1.0

```sh
sudo apt install ./clifrd_0.2.0_amd64.deb ./clifr_0.2.0_amd64.deb       # Debian, Ubuntu
sudo dnf install ./clifrd-0.2.0-1.x86_64.rpm ./clifr-0.2.0-1.x86_64.rpm  # RHEL, Rocky, Alma
```

- **Upgrade clifr wherever you read recordings**, not only on the recorded hosts. 0.2.0 records schema 15 (0.1.0: schema 10), and clifr 0.1.0 refuses a newer recording ("recorded by a newer clifrd … update clifr"), a bundle or `--host` included.
- **The existing recording stays readable.** What 0.1.0 did not record (namespaces for `lsns`, CPU and memory topology for `lscpu` and `lsmem`, per-thread values for `atop`, I/O priorities for `iotop`, signal senders, logins) is missing for that part: the commands say from when it is recorded.

### What's new

**Ten more tools**, each following the real tool's code for the versions on the tested distributions:

| Tool | What it shows from the recording |
|---|---|
| `atop` | the screen since boot at a moment, or `atop INTERVAL` over a range; the process views `-m -d -s -v -c` |
| `htop` | the default screen at a moment, as text |
| `iotop` | `iotop -b`: I/O per process between two samples |
| `sar` | `sar -f`'s reports over a range: CPU, memory, paging, disks, network, sockets, PSI, interrupts and more |
| `who`, `w` | who was logged in, from utmp and logind |
| `lsipc` | System V IPC limits and objects |
| `lscpu` | CPUs, caches, topology, vulnerabilities, the hypervisor |
| `lsmem` | memory blocks, online and offline |
| `lsns` | the processes' namespaces |

That makes 45 tools, plus clifr's own 6 commands.

**Also new:**
- **Who killed a process**: the sender of a fatal signal (PID, command and user, or the kernel), in `clifr life` (SENT BY) and `clifr events`.
- **`last`** shows logins and logouts, not only reboots, and takes a range.
- **`vmstat`** gains `-a -w -t -n -y -S`, `-s -f -D`, `-d -p -m`; **`iostat`** gains `-c -d -x -s -k -m -z -N -t -y` and the first line.
- **`ps --container NAME`**: one container's processes.
- **`--json`** for `sar`, `htop`, `iotop` and `atop`: what the screen shows, one object per row.
- **`clifr verify`** also compares `atop`, `iotop` and `sar` with the real tools, in the recorded host's time zone.
- **Clock steps** (an NTP jump, a manual `date -s`) no longer move process start times or keys.
- **Lost TCP events**: the next full dump of the connection table comes a minute later instead of five, and `ss`, `netstat` and `lsof -i` print an "incomplete:" header for the time affected.

### Tested on

| Distribution | Kernel | How |
|---|---|---|
| Ubuntu 26.04 | 7.0 | the development desktop, bare metal: daily use, the benchmarks |
| Ubuntu 24.04 | 6.8 | KVM virtual machine (new in 0.2.0) |
| Ubuntu 22.04 | 5.15 | KVM virtual machine |
| Rocky Linux 8.10 | 4.18 (cgroup v1) | KVM virtual machine, SELinux enforcing |
| AlmaLinux 9.8 | 5.14 | KVM virtual machine, SELinux enforcing |

In each virtual machine the packages pass the installed-service checks, eBPF in all three program modes, the end-to-end test, the ground-truth test (43 of 43 checks), the network features (`--metrics`, `--serve`, TLS) and the sos plugin: 23 of 23 checks on Rocky 8 and Alma 9 (with SELinux), 21 of 21 on Ubuntu. The packages also install and remove cleanly in Ubuntu 22.04 and 24.04 and Rocky 8 and 9 containers. Each new tool was compared with the real one on the desktop and in the four virtual machines.

### What it costs

At the busy-server benchmark (80,000 PostgreSQL transactions a second, 2026-11-23): **2.2% of one core** (1.9% in 0.1.0), about 290 MiB of memory on average, 330 MiB at most. The increase is the per-thread values that `atop` and `iotop` need. Desktop and mixed-load figures were measured for 0.1.0 and are below.

### Known limitations

As in 0.1.0 (below), and:
- `lsns` lists only namespaces with a process in them: a namespace held only by an open file, a socket or a bind mount is not recorded.
- `htop` shows processes, not user threads; `iotop` shows processes only (as `iotop -P`).
- `lscpu` has no BIOS lines (the DMI table is root's only); `atop` cannot show the CID column for containers with their own host name.

## clifr 0.1.0 (pre-release), 2026-11

The first public release: packages for x86_64 Linux. clifr is a **working prototype**: tested for days in virtual machines and on one desktop, not yet on a production server. Please try it on machines where an incident would not hurt, and report what you find.

### What it is

clifr (**command line flight recorder**) is a flight recorder for Linux servers. **`clifrd`** records, all the time, which processes existed and which started and exited (even for a few milliseconds, through eBPF). It also records every TCP connection and who owned it, open files, mounts, routes, kernel messages and the system-wide counters. Everything goes into Parquet files in `/var/lib/clifr`, kept 72 hours by default.

**`clifr`** later rebuilds the output of 35 familiar tools (`ps`, `top`, `ss`, `lsof`, `df`, `free`, `vmstat`, `iostat`, `ip`, `dmesg`, …) as they would have looked at a past moment or over a range. It adds 6 commands of its own (`events`, `life`, `oom`, `mounts`, `containers`, `pstore`):

```sh
clifr --at "02:45" "ps aux"
clifr --since "2 hours ago" events
clifr diff --at "14:00" --at "14:20" "ss -ltnp"
```

It never runs the command: it reads the recording, on the recorded host or anywhere else from a bundle.

### Downloads

| File | What |
|---|---|
| [`clifrd_0.1.0_amd64.deb`](https://github.com/jlruedab/clifr/releases/download/v0.1.0/clifrd_0.1.0_amd64.deb), [`clifrd-0.1.0-1.x86_64.rpm`](https://github.com/jlruedab/clifr/releases/download/v0.1.0/clifrd-0.1.0-1.x86_64.rpm) | the recorder: a static Go binary, the systemd unit, the sos plugin |
| [`clifr_0.1.0_amd64.deb`](https://github.com/jlruedab/clifr/releases/download/v0.1.0/clifr_0.1.0_amd64.deb), [`clifr-0.1.0-1.x86_64.rpm`](https://github.com/jlruedab/clifr/releases/download/v0.1.0/clifr-0.1.0-1.x86_64.rpm) | the query tool (needs glibc 2.28 or later) |
| [`SHA256SUMS`](https://github.com/jlruedab/clifr/releases/download/v0.1.0/SHA256SUMS), [`SHA256SUMS.asc`](https://github.com/jlruedab/clifr/releases/download/v0.1.0/SHA256SUMS.asc) | checksums, and their signature |

Check the download before installing. The release key is [`KEYS`](https://raw.githubusercontent.com/jlruedab/clifr/v0.1.0/KEYS), in the repository:

```sh
gpg --import KEYS                       # once: the release key, from the repository
gpg --verify SHA256SUMS.asc SHA256SUMS  # must say "Good signature"
sha256sum -c --ignore-missing SHA256SUMS
```

The release key's fingerprint is `2AD0 6804 EA2D 2396 1971  79AC 6336 C307 D721 2C5F`.

### Install

```sh
sudo apt install ./clifrd_0.1.0_amd64.deb ./clifr_0.1.0_amd64.deb      # Debian, Ubuntu: starts the service
sudo dnf install ./clifrd-0.1.0-1.x86_64.rpm ./clifr-0.1.0-1.x86_64.rpm  # RHEL, Rocky, Alma
sudo systemctl enable --now clifrd                                       # RPM: not started by itself
sudo usermod -aG clifr "$USER"                                           # optional: query without sudo
```

Then `sudo clifrd doctor` tells what the machine supports, and `clifr info`, after the first 5 minutes, what was recorded. The [installation guide](https://github.com/jlruedab/clifr/blob/v0.1.0/install.md) covers requirements, RHEL 8's eBPF privileges, upgrades and removal. The [user guide](https://github.com/jlruedab/clifr/blob/v0.1.0/userguide.md) has 13 use cases (an OOM kill, a crash, who connected to a database, …), configuration and the architecture.

### Tested on

| Distribution | Kernel | How |
|---|---|---|
| Ubuntu 26.04 | 7.0 | the development desktop, bare metal: daily use, a 7-day soak, the benchmarks |
| Ubuntu 22.04 | 5.15 | KVM virtual machine |
| Rocky Linux 8.10 | 4.18 (cgroup v1) | KVM virtual machine, SELinux enforcing |
| AlmaLinux 9.8 | 5.14 | KVM virtual machine, SELinux enforcing |

In each virtual machine the packages pass the installed-service checks, eBPF in all three program modes, the end-to-end test, the ground-truth test (43 of 43 checks), the network features and the sos plugin. The kernel needs BTF (`/sys/kernel/btf/vmlinux`). Without it clifrd falls back to the process connector and to sampling TCP connections every 30 seconds.

### What it costs

| | Desktop (Ubuntu 26.04) | Mixed server load (3 VMs, 4 days) | Busy-server benchmark |
|---|---|---|---|
| CPU | 0.35% of one core | 0.53–0.64% of one core | 1.9% of one core |
| Memory (RSS) | about 88 MiB | 79–117 MiB on average, 137 MiB at most | about 290 MiB on average, 335 MiB at most |
| Disk | about 20 MiB a day | 101–106 MiB a day | capped at 2 GB |

The busy-server benchmark is 80,000 PostgreSQL transactions a second: there clifr added about 1 µs (1–2%) of latency. The service runs with limits: low CPU weight, at most half a core, at most 768 MiB, at most 2 GB of data.

The mixed-load soak (2026-11-13 to 17) ran PostgreSQL, nginx, cron-like bursts and memory spikes in Rocky 8, Alma 9 and Ubuntu 22.04. The host interrupted it once for about 6 hours, and clifrd recovered from that unclean stop by itself. Each VM recorded about 5.6 million processes and 7.2 million TCP connections:
- no restarts, skipped samples or dropped events;
- retention deleted the oldest hours on time;
- `clifr verify` passed all 68 checkpoints in each VM against the real tools' output.

### Highlights

- **41 commands** rebuilt for a moment or a range, with the options of the real tools. Output matches what the recorded distribution's tool versions print (procps, util-linux, iproute2, sysstat, …).
- **Events, not only samples**: process starts and exits, TCP state changes, OOM kills, mounts and kernel messages arrive through eBPF as they happen. An event budget and memory guards keep a flood from taking clifrd down.
- **Bundles and sos report**: `clifrd bundle` packs a window of the recording into one tar file. The sos plugin adds it to `sos report`, and `clifr --data-dir FILE.tar` reads it on another machine.
- **Integrity**:
  - every data file's SHA-256 is logged when written, and `clifr verify --integrity` checks the recording or a bundle;
  - writes are crash-safe, damaged files are skipped with a warning, and a full disk is handled;
  - a crash shows as `crash` in `clifr last reboot`.
- **Forward-secure sealing** (optional, `clifrd seal-setup`): an HMAC chain whose key evolves after every flush. Someone who becomes root later cannot change, remove or reorder what was sealed before without `clifr verify --integrity --seal-key KEY` reporting it. The verification key is printed once and never stored on the host. See [docs/sealing.md](https://github.com/jlruedab/clifr/blob/v0.1.0/docs/sealing.md).
- **Kernel crash records** (`clifr pstore`): after a panic, the kernel's own last messages, saved in UEFI variables or ramoops, are stored at the next boot. RHEL needs one or two boot options for this; see the user guide.
- **Opt-in network features**, off by default (a default install opens no port and makes no connection):
  - `--metrics`: Prometheus metrics in Node Exporter's format;
  - `--serve`: remote queries with `clifr --host`. Every request needs a token, and TLS is required except on loopback.
- **`--redact`** masks secrets in command lines before they are stored.

### Known limitations

- **The last minutes are not queryable** until the next flush, every 5 minutes. A crash or power loss loses up to that much.
- **Open files are sampled** (every 2 minutes) and kept from their second sighting: a briefly opened file is missed.
- **Events can be lost** when a user forks, execs or connects faster than clifrd drains its buffers. Losses are counted, and range queries say so.
- **One machine for the benchmarks**, synthetic loads, and no production server yet. arm64 builds but has never run.
- **Not a security audit system**: no file reads or writes are recorded, and root can stop clifrd. Sealing makes changes to what was already recorded detectable, not prevented.
- **The recording is sensitive**: it holds command lines (which can contain passwords) and connection endpoints. It is readable by root and the `clifr` group. Use `--redact`, and add only trusted administrators to the group.

The full list is in the README's [Limitations](https://github.com/jlruedab/clifr/blob/v0.1.0/README.md#limitations).

### License

AGPL-3.0-only. The eBPF programs are GPL-2.0-only OR BSD-2-Clause, and the sos plugin is GPL-2.0-only. Contributions are signed off under the DCO ([CONTRIBUTING.md](https://github.com/jlruedab/clifr/blob/v0.1.0/CONTRIBUTING.md)).
