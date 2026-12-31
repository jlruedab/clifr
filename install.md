# clifr installation guide

This guide installs the two parts of clifr on a Linux host:

| Package | Binary | What it does |
|---|---|---|
| `clifrd` | `/usr/sbin/clifrd` | The recorder. A systemd service that records processes, TCP connections, open files, mounts and system counters into `/var/lib/clifr`. |
| `clifr` | `/usr/bin/clifr` | The command-line tool that reads the recording and prints what `ps`, `ss`, `top`, `vmstat` and some 35 other tools would have printed at a past moment. |

You need both on the host you want to record. The `clifr` package alone can also be installed on an analysis machine that reads recordings copied from other hosts (see [Centralized analysis](userguide.md#centralized-analysis) in the user guide).

Once it is installed, continue with the [user guide](userguide.md).

> clifr has been tested on one bare-metal machine for weeks and in virtual machines of the distributions below, not yet on production servers. See the README's [Status](README.md#status).

## Contents

1. [Requirements](#1-requirements)
2. [Getting the packages](#2-getting-the-packages)
3. [Debian and Ubuntu](#3-debian-and-ubuntu)
4. [RHEL, AlmaLinux and Rocky Linux](#4-rhel-almalinux-and-rocky-linux)
5. [openSUSE](#5-opensuse)
6. [Installing without packages](#6-installing-without-packages)
7. [After installing](#7-after-installing)
8. [Upgrading](#8-upgrading)
9. [Uninstalling](#9-uninstalling)
10. [Troubleshooting](#10-troubleshooting)

## 1. Requirements

| | Requirement |
|---|---|
| Architecture | x86_64 and, from 0.6.1, arm64. arm64 is tested less: its packages in an emulated Ubuntu 24.04 VM and, installed without starting the service, in Rocky Linux 8; the unit, eBPF and end-to-end tests on Ubuntu 22.04 and 24.04. On Raspberry Pi OS (a Raspberry Pi 4) it records by sampling only, see below. |
| Kernel | Linux with BTF type information, i.e. the file `/sys/kernel/btf/vmlinux` exists. That is the case on RHEL 8.2 and later, RHEL 9, Ubuntu 22.04 and later, current Debian, and openSUSE Leap 16 and Tumbleweed. |
| Distributions tested | Ubuntu 26.04 (kernel 7.0, bare metal, weeks of use), and in VMs on 2026-10-20: Rocky Linux 8.10 (kernel 4.18, SELinux enforcing), AlmaLinux 9.8 (5.14, SELinux enforcing), Ubuntu 22.04.5 (5.15); later also AlmaLinux 10, Debian 13, Ubuntu 24.04 and openSUSE Leap 16.0 (6.12) and Tumbleweed (snapshot 20261225, 7.3), both SELinux enforcing, 2026-12-27. |
| systemd | Required by the packages (the recorder runs as a service). |
| glibc | 2.28 or later for `clifr` (RHEL 8 has 2.28). `clifrd` is a static binary with no library dependency. |
| Disk | By default clifrd keeps 72 hours and never more than 2 GB in `/var/lib/clifr`. A typical desktop or quiet server uses 15–25 MB per day; a server with hundreds of new connections per second about 180 MB per hour, so it reaches the 2 GB cap in about 11 hours. Both limits can be changed (see [Configuration](userguide.md#6-configuration)). |
| Memory | About 50–100 MB on a quiet machine, about 300 MB on a very busy one. The service is hard-limited to 768 MB (`MemoryMax`). |
| CPU | About 0.4% of one core on a desktop, about 2% of one core on a very busy server. The service has a low CPU weight, so the real workload always comes first. |

Check the kernel before you start:

```sh
uname -r
ls -l /sys/kernel/btf/vmlinux
```

If `/sys/kernel/btf/vmlinux` is missing, clifrd still runs but without eBPF: it falls back to the kernel's process connector for process events and to sampling every 30 seconds for TCP connections. Short-lived connections are then missed. Raspberry Pi OS (Trixie, kernel 6.18) has neither BTF nor the process connector: there short-lived processes are missed too. `clifrd doctor` says what your kernel supports.

## 2. Getting the packages

### From the repository

The simplest way: apt, dnf or zypper then also brings the upgrades. The [repository](https://github.com/jlruedab/clifr-packages) has the packages from 0.6.0 on (arm64 from 0.6.1), the last three versions.

Debian and Ubuntu:

```sh
sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSLo /etc/apt/keyrings/clifr.asc https://jlruedab.github.io/clifr-packages/clifr.asc
sudo curl -fsSLo /etc/apt/sources.list.d/clifr.sources https://jlruedab.github.io/clifr-packages/clifr.sources
sudo apt update
sudo apt install clifrd clifr
```

RHEL, AlmaLinux and Rocky Linux:

```sh
sudo curl -fsSLo /etc/yum.repos.d/clifr.repo https://jlruedab.github.io/clifr-packages/clifr.repo
sudo dnf install clifrd clifr
sudo systemctl enable --now clifrd
```

openSUSE:

```sh
sudo curl -fsSLo /etc/zypp/repos.d/clifr.repo https://jlruedab.github.io/clifr-packages/clifr.repo
sudo zypper install clifrd clifr
sudo systemctl enable --now clifrd
```

dnf and zypper ask whether to accept the key: it must be `2AD06804EA2D2396197179AC6336C307D7212C5F`, the one in [`KEYS`](KEYS). It signs the repository's index, which holds the SHA-256 of every package, and each download is checked against that. The packages themselves are not signed: a system set to require signed packages refuses them.

Then read your distribution's section below for what the installation does, and [check the installation](#check-the-installation).

### From a release

Download the packages for your distribution, `SHA256SUMS` and `SHA256SUMS.asc` from the [releases page](https://github.com/jlruedab/clifr/releases), and the release key, the file [`KEYS`](KEYS) of this repository. Then check them:

```sh
gpg --import KEYS                        # once
gpg --verify SHA256SUMS.asc SHA256SUMS   # must say "Good signature"
sha256sum -c --ignore-missing SHA256SUMS # each downloaded package: OK
```

`gpg --verify` must report the key `2AD06804EA2D2396197179AC6336C307D7212C5F`; compare it with the fingerprint in `KEYS` and in the release notes. A warning that the key "is not certified with a trusted signature" only means you have not signed it yourself; "BAD signature", or a `sha256sum` line that does not say `OK`, means the files were changed: do not install them.

### From the source

Packages are built from the source tree with `packaging/build.sh`, on an x86_64 machine with Docker (the CLI is built in a Rocky Linux 8 container so it runs on glibc 2.28; the arm64 packages are cross-compiled there). The first build makes that container image, which takes a few minutes:

```sh
git clone https://github.com/jlruedab/clifr && cd clifr
packaging/build.sh                         # or: DOCKER="sudo docker" packaging/build.sh
                                           # x86_64 only: ARCHES=amd64 packaging/build.sh
ls dist/
```

`dist/` then holds eight files: a `.deb` and an `.rpm` of each program for x86_64 (`amd64`, `x86_64` in the names) and for arm64 (`arm64`, `aarch64`). Built at a release tag (`git checkout v0.7.0`), they carry that version (`clifrd_0.7.0_amd64.deb`, `clifrd-0.7.0-1.x86_64.rpm`). Otherwise the version is a snapshot of the next release, taken from the last git commit: its time in UTC (date and time to the second), then its hash, so a package built from a later commit always installs as an upgrade, and the release itself as an upgrade of its snapshots:

```
clifr_0.7.0~git20261105.142233.6f30dcebea9e_amd64.deb
clifrd_0.7.0~git20261105.142233.6f30dcebea9e_amd64.deb
clifr-0.7.0-0.git20261105.142233.6f30dcebea9e.x86_64.rpm
clifrd-0.7.0-0.git20261105.142233.6f30dcebea9e.x86_64.rpm
```

Copy the two files for your distribution and architecture to the host (`uname -m`: `x86_64` or `aarch64`).

What the packages contain:

| File | Package |
|---|---|
| `/usr/sbin/clifrd` | clifrd |
| `/usr/lib/systemd/system/clifrd.service` | clifrd |
| `/etc/clifr/clifrd.yml` (configuration, kept on upgrade) | clifrd |
| `/usr/lib/sysusers.d/clifr.conf` (creates the `clifr` group) | clifrd |
| `/usr/share/clifr/sos/clifr.py` (plugin for `sos report`) | clifrd |
| `/usr/share/clifr/clifrd-metrics.conf` (systemd drop-in to copy only if you turn on Prometheus metrics, see the [user guide](userguide.md#clifrd-as-a-metrics-source-metrics)) | clifrd |
| `/usr/share/clifr/clifrd-serve.conf` (systemd drop-in to copy only if you serve the recording to `clifr --host`, see the [user guide](userguide.md#querying-another-host-directly---host)) | clifrd |
| `man clifrd`, bash completion | clifrd |
| `/usr/bin/clifr`, `man clifr`, bash completion | clifr |
| `/usr/share/doc/clifr*/`: `LICENSE` (AGPL-3.0), `LICENSING.md`, `THIRD_PARTY_NOTICES`; clifrd's eBPF sources in `ebpf/` | both |

## 3. Debian and Ubuntu

Install both packages with apt, which also installs their dependencies (from the [repository](#from-the-repository): `sudo apt install clifrd clifr`):

```sh
sudo apt install ./clifrd_*_amd64.deb ./clifr_*_amd64.deb   # on arm64: ..._arm64.deb
```

What the installation does:

1. Creates the system group `clifr` (members may read the recording).
2. Installs the service, **enables it and starts it** (Debian's convention for services). Recording begins immediately.
3. Creates `/var/lib/clifr` (mode 0750, group `clifr`) on the first start.

If you would rather review the configuration before the recorder starts, install the packages, then stop it, edit `/etc/clifr/clifrd.yml` and start it again:

```sh
sudo systemctl stop clifrd
sudoedit /etc/clifr/clifrd.yml
sudo systemctl start clifrd
```

If you use `sos report` (`sosreport` package), the clifr plugin is found automatically; see [section 7](#sos-report-plugin).

Now [check the installation](#check-the-installation).

## 4. RHEL, AlmaLinux and Rocky Linux

Install both packages with dnf (from the [repository](#from-the-repository): `sudo dnf install clifrd clifr`):

```sh
sudo dnf install ./clifrd-*.x86_64.rpm ./clifr-*.x86_64.rpm   # on arm64: ....aarch64.rpm
```

On RPM-based distributions a newly installed service is **not** started automatically (the distribution's presets decide). Enable and start it:

```sh
sudo systemctl enable --now clifrd
```

Notes for these distributions:

- **SELinux.** clifrd runs unconfined, like other services without a policy module of their own. In the tested VMs (Rocky 8.10 and AlmaLinux 9.8, SELinux enforcing) there were no denials. To check on your host:

  ```sh
  sudo ausearch -m AVC -c clifrd     # "<no matches>" is what you want
  ```

- **RHEL 8 and eBPF privileges.** clifrd loads its eBPF programs with the capabilities CAP_BPF and CAP_PERFMON. Kernels before 5.8 do not know these capabilities and need CAP_SYS_ADMIN instead. RHEL 8.10's kernel worked with the shipped unit in the tested VM. If on your RHEL 8 host the journal shows `process events: proc_connector` instead of `process events: ebpf` (see [Check the installation](#check-the-installation)), add CAP_SYS_ADMIN with a drop-in file:

  ```sh
  sudo systemctl edit clifrd
  ```

  and enter:

  ```ini
  [Service]
  CapabilityBoundingSet=CAP_SYS_ADMIN CAP_SYS_PTRACE CAP_DAC_READ_SEARCH CAP_NET_ADMIN CAP_BPF CAP_PERFMON CAP_SYS_RESOURCE CAP_SYSLOG CAP_LINUX_IMMUTABLE
  ```

  then `sudo systemctl restart clifrd`.

- **systemd 239 (RHEL 8)** logs that it does not know `ProtectKernelLogs`, `ProtectClock` and `ProtectHostname` when it loads the unit. These warnings are harmless: the settings are ignored.

- **cgroup v1 (RHEL 8's default).** Supported. `clifr ... systemd-cgls` and `containers` read the process's cgroup lines as RHEL 8 writes them.

Now [check the installation](#check-the-installation).

## 5. openSUSE

For Leap 16 and Tumbleweed. Use the [repository](#from-the-repository), or install the same `.rpm` packages with zypper. Downloaded files are not signed themselves (the release's `SHA256SUMS` is), so zypper refuses them without `--allow-unsigned-rpm`: [check the download](#from-a-release) first.

```sh
sudo zypper install --allow-unsigned-rpm ./clifrd-*.x86_64.rpm ./clifr-*.x86_64.rpm
```

The service is not started automatically. Enable and start it:

```sh
sudo systemctl enable --now clifrd
```

Notes for openSUSE:

- **SELinux** is enforcing on Leap 16 and Tumbleweed. There were no denials for clifrd in the tested VMs; check on your host as in [section 4](#4-rhel-almalinux-and-rocky-linux).
- **`clifrd --test-ebpf` of 0.6.0** reports one false failure there, "oom kill: victim and its RSS": the test's limit was too low, the recorded value is right. Fixed in 0.6.1.
- **Output.** From 0.6.1, clifr prints `df`, `who`, `last` and `uptime` as Leap 16's own tools do, and for Tumbleweed also `w`, `ps auxf`, `netstat` and `lsof`; 0.6.0 prints them in its default style. Tumbleweed moves on: a later snapshot's tools may differ from the one checked (20261225).
- **sos report.** openSUSE has no `sos` package (it has `supportutils`, for which clifr has no plugin). To hand a recording to someone else, use `sudo clifrd bundle -o FILE.tar`.
- Leap 15 and SUSE Linux Enterprise have not been tested. `sudo clifrd doctor` shows what clifrd can record there.

Now [check the installation](#check-the-installation).

## 6. Installing without packages

On another architecture, or to try clifr without packages, build the binaries and install them by hand. You need Go 1.26 or later (the source pins its exact toolchain, which `go` downloads by itself) and, for `clifr`, a C++ compiler (`g++`):

```sh
CGO_ENABLED=0 go build -o clifrd ./cmd/clifrd   # static recorder
go build -o clifr ./cmd/clifr                   # CLI (DuckDB, needs cgo and g++)

sudo install -m 0755 clifrd /usr/sbin/
sudo install -m 0755 clifr /usr/bin/
sudo install -D -m 0644 deploy/clifrd.yml /etc/clifr/clifrd.yml
sudo install -D -m 0644 deploy/clifr-sysusers.conf /usr/lib/sysusers.d/clifr.conf
sudo systemd-sysusers
sudo install -m 0644 deploy/clifrd.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now clifrd
```

If a build stops with "no space left on device", `/tmp` is too small for Go's temporary files (on a Raspberry Pi with 2 GB of memory it is a tmpfs of about 100 MB). Use a directory on the disk, then run the build again:

```sh
mkdir -p ~/go-tmp
export TMPDIR=~/go-tmp
```

A `clifr` binary built this way needs the glibc of the machine it was built on (or later). That is why the packages build it in a Rocky Linux 8 container.

To try the recorder for a few minutes without installing anything:

```sh
D=$(sudo mktemp -d)   # a directory only root can write
sudo ./clifrd --data-dir "$D" --protect-files=false --interval 5s --flush-interval 1m --duration 10m
# in another terminal (D=... the same directory), after the first flush (1 minute here):
sudo ./clifr --data-dir "$D" info
sudo ./clifr --data-dir "$D" --at "-90s" "ps aux"
```

Running as root, clifrd refuses a data directory that belongs to another user or that others can write (a fixed name in `/tmp` someone else created first, say): that user could redirect what it writes and deletes there.

## 7. After installing

### Check the installation

**1. What the system supports.** `clifrd doctor` loads the eBPF programs, unloads them again, reads each data source once and prints the recording level. It records nothing:

```console
$ sudo clifrd doctor
clifrd doctor: what this system supports (nothing is recorded)
  kernel           ok 7.0.0-42-generic amd64
  BTF              ok /sys/kernel/btf/vmlinux present
  privileges       ok uid 0; CAP_DAC_READ_SEARCH CAP_NET_ADMIN CAP_SYS_PTRACE CAP_SYS_ADMIN CAP_SYS_RESOURCE CAP_PERFMON CAP_BPF
  process events   ok eBPF (ringbuf, fork/exec/exit tp_btf, OOM kills)
  TCP events       ok eBPF (ringbuf, fentry, state tp_btf, time-wait end exact)
  socket dumps     ok sock_diag (75 sockets now)
  fd counts        ok the size of /proc/<pid>/fd (Linux 6.2+): unchanged processes are not re-read
  process I/O      ok /proc/<pid>/io readable
  mount events     ok mountinfo readable (changes via POLLPRI)
  configuration    ok /etc/clifr/clifrd.yml valid
  data directory   ok /var/lib/clifr mode 750, owner 0:968, 388.3 GiB free
Recording level: full: process and TCP events from eBPF, samples, fd walks, keyframes
```

The last line is what matters:

| Recording level | Meaning |
|---|---|
| `full` | Everything: process and TCP events from eBPF, so even a process or connection lasting milliseconds is recorded. |
| `reduced` | Process events from eBPF or the kernel's process connector, but TCP connections only sampled every 30 s (or the reverse). Short-lived connections or processes are missed. |
| `sampling only` | No events at all: processes, sockets and files only at each 30 s sample. |

**2. The service is running.**

```console
$ systemctl status clifrd
$ journalctl -u clifrd -b --no-pager -o cat | head -4
Started clifrd.service - clifr flight recorder (processes, sockets, open files, system counters).
clifrd: 2026/11/05 09:22:47 recording to /var/lib/clifr (Parquet, flushed every 5m0s) every 30s (fd walk every 2m0s)
clifrd: 2026/11/05 09:22:47 process events: ebpf (ringbuf, fork/exec/exit tp_btf, oom)
clifrd: 2026/11/05 09:22:48 TCP: events (ringbuf, fentry, state tp_btf, time-wait end exact), keyframe every 5m0s
```

`process events: ebpf` and `TCP: events` mean full recording under the service. `doctor` runs with all of root's privileges; the journal shows what the service itself got.

**3. Data can be read.** clifrd keeps new data in memory and writes it to disk every 5 minutes, so **wait 5 minutes after the first start**, then:

```sh
sudo clifr info                      # the recording's range, size, rows
sudo clifr --at "-6m" "ps aux"       # processes 6 minutes ago
```

Until the first flush clifr answers `... is after the end of the recording (last sample ...): clifrd writes to disk every 5m0s, so the latest minutes may not be there yet`. That is expected; it is not an error. The same applies afterwards to the most recent minutes: they are on disk at the next flush.

### Let administrators use clifr without sudo

The recording contains every user's command lines, so it is readable only by root and the `clifr` group. Add trusted administrators to the group:

```sh
sudo usermod -aG clifr alice
```

The user must log in again (or run `newgrp clifr`) for the new group to apply. Then `clifr` works without `sudo`.

### sos report plugin

The clifrd package installs a plugin for `sos report` (sos 4.x). It adds a bundle of the recording to the report, so the support engineer who receives a sosreport can run clifr on it:

```sh
sudo sos report -o clifr                       # only the clifr plugin; the last 6 hours
sudo sos report                                # the full report includes it too
sudo sos report -k clifr.window=24h            # a longer window ("all": the whole recording)
sudo sos report -k clifr.start="2026-11-05 12:00" -k clifr.end="2026-11-05 13:00"
```

Inside the report the bundle is `sos_commands/clifr/clifr-bundle.tar`, beside `clifrd --version`, `clifrd doctor` and a copy of `/etc/clifr`. Plan for its size: about 175 MB per hour on a very busy server, a few MB per hour on a quiet one (Parquet files hardly compress further). With `sos report --clean` the bundle is left out, because sos's obfuscation cannot process it.

The plugin is installed as `/usr/share/clifr/sos/clifr.py` and linked into sos's plugin directory while sos is installed: clifrd and sos can be installed in either order, and removing sos removes the link (and nothing of sos's directory is left behind). Without sos, nothing is installed into sos's directory. The plugin belongs to sos's `system` profile, so a full `sos report` runs it. Unlike the rest of clifr it is licensed GPL-2.0-only, as sos is (see `LICENSING.md`).

### Seal the recording (optional)

Sealing lets you show later that the recording was not changed after it was written, even by someone who became root on the host afterwards (user guide: [Sealing](userguide.md#sealing-showing-that-a-recording-was-not-altered)). It is off until you set it up, once per host; clifrd does not need a restart:

```sh
sudo clifrd seal-setup > web01.key       # the key on standard output, explanations on the terminal
```

Then move `web01.key` **off the host** (a password manager, or the machine where you analyse recordings) and delete it here. The key is shown only once and clifrd does not store it: that is what makes sealing work. Anyone who has it can also create seals, so keep it like a password. Check later with `clifr verify --integrity --seal-key @web01.key`, on the host or on a bundle.

- Leave `/var/lib/clifr/integrity/seal.state` out of backups and VM snapshots: a copy holds the key of its moment, and restoring it brings that key back.
- If the journal is forwarded to a log server, clifrd's hourly `seal anchor` lines there let you detect a recording whose newest part was deleted.
- `clifr info` shows `Sealing: on`, or `LOST` if `seal.state` was deleted or damaged: then run `sudo clifrd seal-setup --new` and keep the new key with the old one.

### Configuration

Settings are in `/etc/clifr/clifrd.yml`. Every line of the shipped file shows the default, so the recorder behaves the same with an empty file. The most common changes are the retention and size cap, and the patterns that mask secrets in command lines. They are explained in the user guide's [Configuration](userguide.md#6-configuration) section. After editing:

```sh
sudo clifrd doctor | grep configuration    # checks the file
sudo systemctl restart clifrd
```

A restart starts a new *run*. Nothing is lost except what was not flushed yet; clifrd writes its buffers on a clean stop.

## 8. Upgrading

With the [repository](#from-the-repository), the system's own upgrade brings them (`apt upgrade`, `dnf upgrade`, `zypper update`). Otherwise install the newer packages as you did the first ones (`apt install ./...deb`, `dnf upgrade ./...rpm`, or `zypper install --allow-unsigned-rpm ./...rpm`). The service is restarted by the package. Recordings made by older versions stay readable by the newer `clifr`; a recording made by a *newer* clifrd than the `clifr` reading it is refused with a message to upgrade clifr. `/etc/clifr/clifrd.yml` is kept if you changed it (on Debian, dpkg asks when the packaged default changed too; on RPM, the new default is saved as `clifrd.yml.rpmnew`).

**From 0.4.0 or older to 0.5.0:** clifrd now makes its finished files immutable, so an accidental `rm -rf` leaves the recording ([user guide](userguide.md#protecting-the-recording-from-an-accidental-rm)). This is on without any change to `clifrd.yml`; `protect_files: false` turns it off. To delete files in `/var/lib/clifr` yourself, or to go back to an older version, stop clifrd and run `sudo clifrd unprotect` first.

## 9. Uninstalling

| Command | Service | `/etc/clifr` | Recording in `/var/lib/clifr` |
|---|---|---|---|
| `sudo apt remove clifrd clifr` | stopped and disabled | kept | kept |
| `sudo apt purge clifrd clifr` | stopped and disabled | deleted | **deleted** |
| `sudo dnf remove clifrd clifr`, `sudo zypper remove clifrd clifr` | stopped and disabled | kept if changed (`.rpmsave`) | kept; delete by hand: `sudo rm -rf /var/lib/clifr` |

To keep a recording before purging, bundle it first:

```sh
sudo clifrd bundle -o /root/clifr-final.tar
```

The `clifr` group is left in place (systemd-sysusers groups are not removed on uninstall); remove it with `sudo groupdel clifr` if you want.

## 10. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `... is after the end of the recording (last sample ...): clifrd writes to disk every 5m0s` | The moment asked for is newer than the last flush. Wait up to 5 minutes, ask for an earlier moment, or use `clifr --now` on that host. `clifr info` prints the recording's range. |
| `nothing was recorded at ...: no samples from ... to ... (clifrd was not running)` | The moment falls in a gap: the machine was off or suspended, or the service was stopped. `clifr --since yesterday events` shows the gaps. |
| `... is between two runs: clifrd's last sample was ..., the next ... (after a reboot)` | The moment is after clifrd's last sample before a reboot, a restart or a stop, and before it recorded again. Even a few seconds there are refused: the last sample does not stand for the minute after it when clifrd stopped. Ask for a moment before the last sample or after the next one. |
| `/var/lib/clifr: permission denied (the recording is readable by root and the clifr group)` | Run with `sudo`, or add the user to the `clifr` group and log in again. |
| `ps: option --foo is not supported for recorded data (see: clifr help ps)` | clifr rebuilds each tool's output from recorded data and accepts only the options it can honour. `clifr help COMMAND` lists them. |
| `recorded by a newer clifrd (schema N) ...: update clifr` | The recording comes from a newer clifrd than this clifr. Install the matching clifr package. |
| `doctor` shows `reduced` or `sampling only` | No BTF (`/sys/kernel/btf/vmlinux`), a kernel too old for the eBPF programs, or missing privileges. On RHEL 8 see the [CAP_SYS_ADMIN drop-in](#4-rhel-almalinux-and-rocky-linux). |
| Journal: `warning: cpu budget exceeded ... fd-interval 2m0s -> 4m0s` | Normal under heavy load: the recorder spends more than its 2% budget and walks open files less often to stay within it. It goes back when the load drops. |
| Journal: `memory guard: recorder live heap ... exceeds the ... memory guard`, or the service restarted with `oom-kill` | The machine tracks far more processes, files or connections than measured so far. See the user guide on `memory_guard` and `MemoryMax`, and report it. |
| Disk fills faster than expected | `clifr info` prints the data kept per day. Lower `retention` or `max_size`. The 2 GB cap is always enforced, oldest hours first. |
| Journal: `pqstore: disk full: deleted the oldest recorded hours ...` or `... recording into memory` | The file system of `/var/lib/clifr` is full. clifrd deletes its own oldest hours (never the newest two) to keep writing; if that is not enough, it keeps recording into memory (about 64 MiB more at most, then dropped: a gap) and tries again every minute, then writes what it held (`disk space again`). `clifr events --type guard` shows `disk_full` and `disk_ok`. Free space, or give `/var/lib/clifr` its own file system. |
| Journal: `pqstore: write failed: ...` | clifrd could not write its files for another reason (an I/O error, a read-only file system, a file deleted while it was written). It keeps recording into memory and tries again every minute, then writes what it held (`writing again`). If the failure lasts, the rows held may grow about 64 MiB at most; then they are dropped (`write failed for too long: dropped ...`, a gap in the recording) and clifrd goes on. `clifr events --type guard` shows `write_failed` and `write_ok`. Look at the error it names. |
| A range query prints `# events lost in this window`, or `clifr info` shows drops | The eBPF buffers overflowed under a burst of events (tens of thousands of connections per second). Short-lived processes or connections of that window may be missing; the periodic dumps correct long-lived ones. |

Logs: `journalctl -u clifrd`. Increase detail temporarily with `log_level: debug` in `/etc/clifr/clifrd.yml` and a restart. In a sosreport the same journal is under `sos_commands/logs/` and the service status under `sos_commands/systemd/`.
