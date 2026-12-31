<p align="center"><img src="clifr-logo.png" alt="clifr logo" width="480"></p>
<p align="center"><em>time-travel for your Linux system</em></p>

# clifr — a Linux flight recorder

<p align="center"><img src="clifr_demo.gif" alt="clifr demo"></p>

<p align="center"><img src="clifr-tui_demo.gif" alt="clifr tui demo"></p>

<p align="center">A full video with descriptions: <a href="https://www.youtube.com/watch?v=OEtYb0B2fYE">https://www.youtube.com/watch?v=OEtYb0B2fYE</a></p>

## What is clifr?

clifr (**command line flight recorder**) is a "black box" for Linux servers: a flight recorder that keeps a continuous record of what happens on the system, so you can go back later and see what the machine looked like at any moment in the past.

It comes in two parts:

- **`clifrd`**, the recorder. It runs as a background service and records non-stop:
  - which processes existed, with their CPU, memory and command line;
  - every process that started or exited, even if it lived for a few milliseconds;
  - every network connection: who opened it, to whom, and when;
  - open files, disks, mounts, network routes, logins, kernel messages and the system-wide counters.

  It keeps the data in `/var/lib/clifr`, 72 hours by default. It uses the kernel's eBPF so short-lived events don't slip through, and it is light: about 2% of one CPU core on a busy server in our tests.
- **`clifr`**, the query tool. It rebuilds the output of the usual commands (`ps`, `top`, `ss`, `lsof`, `df`, `free`, `vmstat`, `ip`, `dmesg` and 51 in total) **as they would have looked at a past moment**:

  ```sh
  clifr --at "2026-11-12 02:45" "ps aux"
  ```

  Times can be a date (`"2026-11-12 02:45"`), a time today (`"02:45"`) or relative (`"2 hours ago"`, `yesterday`). clifr never runs the command: it rebuilds the output from the recording.

**What it's for:** answering questions about something that already happened, when it is too late to look live. For example:

- What was using the memory before the OOM killer killed a process?
- Who connected to the database between 2 and 3 a.m.?
- What changed between before and after an update? (`clifr diff`)
- Did any traffic go through the VPN? (use case 13 of the [user guide](userguide.md#use-case-13-did-any-of-it-go-through-the-office-vpn))

**What it isn't:**

- a security audit system: it does not record file reads or writes, and root can stop it (optional sealing, `clifrd seal-setup`, makes changes to what it already recorded detectable);
- a monitoring system with alerts.

It complements those tools: Prometheus tells you *when* something happened, clifr tells you *what* happened.

**Status:** 0.7.0, licensed AGPL-3.0. Tested on Ubuntu 22.04, 24.04 and 26.04, Debian 13, RHEL/Rocky 8, Alma 9 and 10, openSUSE Leap 16 and Tumbleweed; two soak tests (7 days of desktop use, 4 days under a mixed server load in VMs); benchmarked on one machine; not yet run on a production server ([Status](#status)). Packages for x86_64 and arm64: the [apt, dnf and zypper repository](install.md#from-the-repository), or the [0.7.0 pre-release](https://github.com/jlruedab/clifr/releases) ([release notes](RELEASE-NOTES.md)).

## What commands can I see with clifr?

clifr can rebuild **56 commands**: 50 are the usual Linux tools and 6 are clifr's own. `clifr help COMMAND` shows the options each one supports.

**Processes**

| Command | What it shows |
|---|---|
| `ps` | processes with their CPU, memory, state and command line |
| `top` | the system summary and the busiest processes |
| `atop` | atop's screen since boot or per interval; process views `-m -d -s -v -c` |
| `iotop` | each process's disk reads and writes per interval, as `iotop -b` prints them |
| `htop` | htop's screen at a moment as text: CPU bars, memory, tasks, load, every process (`-t` tree) |
| `pstree` | the process tree |
| `pidstat` | CPU, memory, disk and context switches per process |
| `sar` | sar's reports over a period, as `sar -f` prints a day's file: CPU, memory, swap, load, network |
| `systemd-cgls` | processes grouped by service (cgroups) |
| `systemctl list-units` | systemd's services and their state |

**Network**

| Command | What it shows |
|---|---|
| `ss`, `netstat` | TCP/UDP connections and which process had them open; `netstat -i` the interface table (`-ie` ifconfig's format) |
| `ip` | interfaces (`link`), addresses (`address`), routes (`route`), rules (`rule`), ARP neighbours (`neigh`) and namespaces (`netns`) |
| `nethogs` | each process's TCP traffic per interval (sent and received, on which device), as nethogs's screen or `-t` |
| `nstat` | network protocol counters |
| `conntrack -S`, `-C` | the firewall's connection-tracking statistics |

**Performance tools**

BCC's tracing tools, over a recorded period (`--since`/`--until`), as each prints its lines. All but
`tcptracer` are described in Brendan Gregg's *BPF Performance Tools* (2019).

| Command | What it shows |
|---|---|
| `execsnoop` | every exec over a period, failed ones too (`-x`) |
| `tcpconnect` | every TCP connect over a period |
| `tcpaccept` | every TCP connection a process accepted over a period |
| `tcptracer` | every TCP connect, accept and close over a period |
| `tcpretrans` | every TCP retransmit (and tail loss probe) over a period |

**Files and disks**

| Command | What it shows |
|---|---|
| `lsof` | files and sockets each process had open |
| `df` | used and free space on each file system |
| `mount`, `findmnt` | the mounted file systems |
| `lsblk` | disks and partitions |
| `lslocks` | file locks |
| `swapon` | swap space |
| `iostat` | disk activity |
| `nfsstat`, `mountstats` | NFS statistics |

**Memory and CPU**

| Command | What it shows |
|---|---|
| `free` | used and free memory |
| `vmstat` | memory, CPU and swapping |
| `mpstat` | per-CPU usage |
| `uptime` | time since boot, logged-in users and load average |
| `slabtop` | the kernel's own memory |
| `numastat` | memory per NUMA node |
| `ipcs` | shared memory, semaphores and message queues |
| `lsipc` | the same objects and their system-wide limits, as util-linux lsipc prints them |
| `lscpu` | CPU model, topology, caches, frequencies, vulnerabilities and hypervisor |
| `lsmem` | memory ranges and whether they are online |
| `lsns` | namespaces and the processes in them |

**System**

| Command | What it shows |
|---|---|
| `date`, `hostname`, `uname` | date, host name and kernel version |
| `who`, `w` | who was logged in, from where, and what they were running |
| `last` | logins, logouts and boots |
| `dmesg` | kernel messages |
| `lsmod` | loaded kernel modules |
| `sysctl` | kernel parameters |

**clifr's own**

| Command | What it shows |
|---|---|
| `events` | a timeline of process starts and exits, OOM kills, mounts and systemd units; `--follow`: as it happens |
| `life` | when each process started and ended, even if it lived for milliseconds |
| `oom` | the processes the OOM killer killed and what was using the memory |
| `pstore` | the kernel's own crash message (panic, oops) from a boot that crashed, when the machine saved it across the reboot (pstore) |
| `mounts` | the mount table and its changes |
| `containers` | containers (Docker, Podman, Kubernetes) and their processes |

**Commands for working with the recording**

- `clifr info`: what the recording covers;
- `clifr diff --at A --at B "COMMAND"`: what changed between two moments (`ps`, `ss`, `netstat`, `lsof`, `df`, `mount` and `findmnt`);
- `clifr verify`: compares the reconstruction with real tool output saved during recording
  (reconstructed in the recorded host's time zone, as the tools printed, wherever clifr runs);
- `clifr export TABLE`: the raw data as CSV (text cells a spreadsheet would run as a formula get a leading `'`; `--csv-raw` keeps them as recorded);
- `clifr help`: the general help, or one command's with `clifr help COMMAND`.

Every command works at a moment or over a period:

```sh
clifr --at "2026-11-13 14:30" "ps aux"                              # at a moment
clifr --since "13:00" --until "14:00" --samples "top -b -n 1"       # over a period
```

An option clifr doesn't support is **rejected with an error** rather than quietly giving you something wrong.

## How expensive is clifr for the system?

Only the recorder costs anything all the time. `clifrd` uses some CPU, memory and disk continuously; `clifr` only runs while you query and is gone when it finishes.

Measured on the desktop where clifr is developed (Intel Core Ultra 7 155H, 22 logical CPUs, 61 GB of memory, Ubuntu 26.04, kernel 7.0, ordinary desktop use with about 500 processes, browsers closed), with the packaged service at its defaults (a sample every 30 s, 72 hours kept); CPU and memory over 6 hours on 2026-12-03, disk over the 72 hours before:

| Resource | clifrd | Share of the machine |
|---|---|---|
| CPU | **0.46% of one core** on average | 0.021% of the 22 cores |
| Memory (RSS) | **87 MiB on average**, 114 MiB at most | 0.14% of the memory |
| Disk | **about 23 MiB a day**; 72 MiB with the 72 hours full (0.3.0: 28 MiB a day) | 0.04% of the free disk |
| Disk writes | about 68 MB in 6 hours, 3.1 KB/s on average | |
| Network | **none**: no open ports, no connections | |

You can check every number on your own machine:

```sh
systemctl show clifrd -p ActiveEnterTimestamp -p CPUUsageNSec   # CPU time since the service started
ps -o rss,etime,time,args -C clifrd                              # memory now
sudo du -sh /var/lib/clifr                                       # disk
clifr export samples                                             # clifrd's own figures at every sample (CSV)
```

Here that was 100.3 s of CPU in 6 h 2 min (0.46% of one core, matching clifrd's own 0.464%). On 2026-11-13 it was 0.35%. To tell how much of the rise came from the code, the clifrd of 2026-11-13 (`9d624e0`) and that of 2026-12-05 (`fdefa8a`) recorded the same desktop side by side for 3 hours (2026-12-05, same flags, fresh data directories): 0.389% and 0.439% of one core (0.05 point, 13%, more in each of the three hours), RSS 83 and 94 MiB on average. About half of the rise is the code, mostly the extra per-process reads for `iotop`, `atop` and `htop` since 2026-11-21/22 (thread delays and I/O, I/O priority); the rest is the desktop itself, busier than on 11-13 (the old clifrd now measures 0.39%, not 0.35%). systemd's `MemoryCurrent` shows more (119 MiB, peak 192 MiB) because it counts the page cache of the files clifrd writes, which the kernel hands back as soon as anything else needs it. Each sample took 31 ms at the median and 165 ms at most; between samples nothing is lost, as process starts and exits and TCP state changes arrive straight away through eBPF.

**The ceiling.** The service ships with limits, so clifrd can't take resources away from what matters on the machine:

| Limit | Value | What it means |
|---|---|---|
| `CPUWeight=10` | low priority | when the CPU is busy, everything else goes first (the default is 100) |
| `CPUQuota=50%` | half a core | never more than half a core, even in bursts |
| `MemoryMax=768M` | 768 MiB | the kernel won't let it go past that |
| retention 72 h, 2 GB cap | | the recording never grows past 2 GB, however busy the machine |

clifrd also keeps an eye on itself: above 2% of one core over 5 minutes it walks open files less often, and above its memory guard (`--memory-guard`) it stops tracking the open files of processes with thousands of them and stores shorter command lines. It records these as guard events, which `clifr info` shows. In a 72-hour measurement on this desktop in November, memory reached 759 MiB at most because of an attack test that opened 2.5 million files on purpose; the guards brought clifrd's memory in use down from 686 to 131 MiB within minutes.

**On a busy server.** A desktop is a quiet machine. On the benchmark that imitates a busy server (80,000 PostgreSQL transactions a second, thousands of TCP connections, a constant stream of short-lived processes):

| | Desktop | Busy server (benchmark) |
|---|---|---|
| CPU | 0.46% of one core | 2.2% of one core; about 3% averaged over an hour, with the hourly compaction |
| Memory | 87 MiB | about 290 MiB on average, 336 MiB at most |
| Disk | 23 MiB a day | about 3.3 GiB a day, capped at 2 GB |
| Effect on the application | | about 1 µs (1–2%) added PostgreSQL latency |

The details are in [Results](#results).

**In short:** on an ordinary desktop or server, clifr costs about half of 1% of one core, about 100 MiB of memory and about 23 MiB of disk a day. Under heavy load it goes up to about 2% of a core (3% averaged over an hour, when it compacts the hour just ended) and 300 MiB, and the service's limits stop it at half a core, 768 MiB and 2 GB.

## About this project

**Documentation:** [installation guide](install.md) (Debian/Ubuntu, RHEL/AlmaLinux/Rocky) ·
[user guide](userguide.md) (usage, querying from an AI agent, 15 use cases, Prometheus, configuration, architecture; also as a web page: [jlruedab.github.io/clifr](https://jlruedab.github.io/clifr/)).
This README is the project's technical record: build, design, tests, benchmark results and limitations.

`clifrd` continuously records which processes existed, which TCP
connections and open files each one held, when short-lived processes started
and exited, and the system-wide counters, as Parquet files. The `clifr` CLI
then reconstructs `ps aux`, `top -b`, `ss -tanp`, `lsof -n -P`, `uptime`,
`vmstat`, `mpstat` and `iostat` (and more: `clifr help`) for a past moment or
time range, and lists process
lifetimes, OOM kills and mount changes.

Tools like sar, atop and PCP record metrics and process statistics, but not
the *links* between a process and its sockets and files over time. clifr
began as a proof of concept to answer two questions with evidence:

1. **Accuracy**: does the recording contain what really happened, and is the
   reconstructed output close to what the real commands showed?
2. **Cost**: how much CPU, memory and disk does recording take on a busy
   server, and does it measurably slow down the server's real workload?

The ground-truth test and the benchmark are the main deliverables; see
[Results](#results) and [Limitations](#limitations).

## Use of generative AI

clifr is an AI-heavy project. It is written with [Claude Code](https://claude.com/claude-code),
Anthropic's AI coding tool (model Claude Opus 5.5), and every commit since the first one
(October 2026) carries a `Co-Authored-By: Claude` line.

**What the AI did:** most of the code (the recorder, the eBPF programs, the Parquet store, the
CLI and its reconstructions of the real tools), the tests, the benchmark and capture scripts,
and most of the documentation, this README included. It also ran the builds, tests, virtual
machine checks and benchmarks, and reported their results.

**What the maintainer did:** decided what to build and how: the design, the constraints (for
example: no network unless turned on, never reading `/proc/*/environ`, a CPU budget of 2% of one
core), which tools to support and in what order, and what to measure. The maintainer read every
change before approving it; nothing was committed without that approval, and each commit is
signed off under the [DCO](DCO). The instructions the AI works under are public:
[CLAUDE.md](CLAUDE.md).

**How the work is checked:** not by reading alone.

- **Against the real tools:** every reconstructed command has been compared, line by line, with
  the real tool's output captured beside the recording, on at least one of Rocky Linux 8,
  AlmaLinux 9, Ubuntu 22.04 and 24.04 virtual machines and a desktop running Ubuntu 26.04, most of
  them on all five; the captures are kept under `bench/results/`. `clifr verify` runs the same comparison on any host
  (`clifrd --verify-every`).
- **Against known events:** the [ground-truth test](#tests) creates thousands of processes,
  connections, an OOM kill, mounts and held files whose outcome it knows, and counts what the
  recording found.
- **Tests:** unit tests on every change, and for the recorder an end-to-end test (an incident and
  a recorder restart) and the eBPF self-test, also in the virtual machines.
- **Cost:** the [benchmark](#benchmark) measures CPU, memory, disk and the effect on a busy
  PostgreSQL workload, and is rerun after changes that could move them.
- **Licences:** code that follows another tool's code (to match its output) is taken only from
  licences compatible with the AGPL-3.0 and listed in [LICENSING.md](LICENSING.md); where a
  tool's licence does not allow it, that part was written from the tool's output only.

## Status

Both questions above have answers backed by evidence,
and the recorder has what unattended use needs (systemd unit with limits,
CPU guard rail, retention and size caps, hourly compaction, crash recovery,
drop and missed-event counters, reconciliation with kernel dumps). What has
and has not been tested:

1. **Two soak tests, no production server yet.** The first soak test ran the installed
   packages under the shipped unit for 7 days in ordinary desktop
   use, about 510 processes, not a server load: no restarts, 0.36% of one
   core, program memory steady at about 50 MiB (RSS 97 MiB on average, 222
   at most in a short burst; the cgroup's peak 365 MiB with page
   cache), 16 MiB of data kept per day, no drops (3 eBPF missed runs). It
   found two retention bugs, now fixed: the run's meta and mount table, and
   the values of idle processes and the usage of unchanging file systems,
   were written only once, so after 72 hours retention deleted them and
   `ss`, `lsof`, `df`, `findmnt`, `lsblk`, `uname` and the idle processes of
   `ps`, `top`, `pidstat` and `systemd-cgls` were wrong or empty. Everything
   else `clifr verify` checked matched to the end. Runs longer than their
   retention in the Rocky 8, Alma 9 and Ubuntu 22.04 VMs (`--retention 2h`;
   19 hours across a UTC day boundary, then two of about 4 hours,
   2026-11-11/12) found two more gaps in the oldest hour kept: the hourly
   copies were timed from the run's start, not by the UTC hours retention
   deletes, and `df` lost most file systems' usage.
   Both are fixed (d09b609): with the fixes every view is complete from the
   oldest hour's first minute, `clifr verify` passes, and the few minutes
   left of a deleted hour are no longer counted as recorded.
   The second soak test (2026-11-13 to 11-17, about 96 hours) ran the packages
   with the default 72-hour retention in the three VMs under a mixed server load
   (`bench/mixedload.sh`: PostgreSQL and nginx with persistent and short-lived
   connections, bursts of short processes, log rotation, held files, tmpfs
   mounts, an hourly 400 MiB process), about 5.6 million processes and 7.2
   million TCP connections in the 72 hours kept per VM. The host interrupted
   it once: a hypervisor started on the host stopped all three VMs for about 6
   hours, and their reset was an unclean stop that clifrd recovered from by
   itself. Otherwise: no restarts, no skipped samples, no dropped events,
   0.53–0.64% of one core, RSS 79–117 MiB on average (137 at most), 101–106
   MiB kept per day; retention deleted the oldest hours on time and every view
   was complete from the oldest hour's first minute; `clifr verify` passed
   all 68 checkpoints on each VM.
   Rerun for 24 hours with the 0.3.0 code of 2026-12-05 (`fdefa8a`) at the
   defaults, without the soak's hourly `clifr verify` captures (2026-12-05/06):
   no restarts, skipped samples or dropped events; 0.56–0.69% of one core
   (Alma 9 0.56, Rocky 8 0.65, Ubuntu 22.04 0.69), RSS 84–136 MiB on average
   (166 at most), 97–103 MiB kept per day; the reconciliation found no
   connection the events missed (2–9 kept open too long, of about 2.6 million
   per VM).
2. **Benchmarked on one machine** (Ubuntu 26.04, kernel 7.0, bare metal).
   The targets are tested in KVM virtual machines: Rocky Linux 8.10 (kernel
   4.18, cgroup v1), AlmaLinux 9.8 (5.14) and Ubuntu 22.04 (5.15) pass the
   installed packages under the shipped unit, `--test-ebpf` in all three
   modes (ring buffer and fentry/tp_btf; perf buffer and classic
   tracepoints; kprobes), the end-to-end test, the small ground truth, the
   sos plugin and the network features (`packaging/vm.sh`). Not measured
   there: cost (the benchmarks ran on one machine only). The proc
   connector fallback (process events without eBPF) passes the e2e test and
   the small ground truth (43/43) here and in the three VMs; OOM kills then
   come from the recorded kernel log. openSUSE Leap 16.0 (kernel 6.12,
   SELinux enforcing, 2026-12-27): the 0.6.0 packages, the network features,
   the end-to-end test and the small ground truth pass (43/43 in two runs of
   three; in the first the kernel skipped two runs of the TCP programs, with no
   connection missed); 0.6.0's own `--test-ebpf` reports one false failure there
   (its limit for the OOM victim's RSS, since raised). openSUSE Tumbleweed
   (snapshot 20261225, kernel 7.3.10, the same day) passes the same tests
   (ground truth 43/43), with the same false failure. openSUSE has no sos
   package. The 0.7.0 code passed all of these tests on 2026-12-31 in eight VMs
   (Rocky 8, Alma 9 and 10, Ubuntu 22.04 and 24.04, Debian 13, Leap 16,
   Tumbleweed; ground truth 43/43 in each), the upgrade from 0.6.1 and back, and
   the direct upgrade from 0.1.0 (Rocky 8) and 0.4.0 (Alma 9).
   arm64: built from source on GitHub's
   runners (Ubuntu 22.04 and 24.04, kernels 6.8 and 7.0, 2026-12-27), the unit
   tests, `--test-ebpf` in all three modes and the end-to-end test pass. The
   arm64 packages are tested in an emulated Ubuntu 24.04 VM and, without
   the service, in Rocky Linux 8 (2026-12-28 and, 0.7.0, 2026-12-31); not tested there: the ground truth, long recordings
   and cost. Raspberry Pi OS (Trixie, kernel 6.18, 2026-12-27, in QEMU, without
   systemd): its kernel has neither BTF nor the proc connector, so clifrd only
   samples: processes and connections that live between two samples are missed.
   The same on a real Raspberry Pi 4 (2 GB, the same kernel), where a user built
   both programs and ran short recordings (2026-12-27,
   [discussion #5](https://github.com/jlruedab/clifr/discussions/5)).
3. **Synthetic load only**: pgbench and a load generator over loopback; no
   real server with many peers and containers.
4. **Known open issues**: see [Limitations](#limitations).
5. **Memory**: about 87 MiB on a desktop, about 290 MiB on average (336 at most)
   at the busy load, capped by the unit at 768 MiB. Accepted for the first
   release; on small machines it can be lowered by hand (see the user guide,
   [Memory: what to expect and how to use less](userguide.md#memory-what-to-expect-and-how-to-use-less)),
   and a measured low-memory profile is planned.
6. **Packages.** The .deb and .rpm packages (x86_64 and, from 0.6.1, arm64),
   the bundle and the sos plugin are tested in containers and VMs (see
   [Build](#build) and the [installation guide](install.md)), under the
   AGPL-3.0 ([License](#license)). They are published as GitHub releases
   with signed checksums ([release notes](RELEASE-NOTES.md)) and, from 0.6.1,
   in an [apt, dnf and zypper repository](install.md#from-the-repository) whose
   index is signed; the packages themselves are not.

Not tested yet: a recording on a production server checked with
`clifr verify`. Reports from anyone running it are welcome (open an issue).
clifr has no telemetry: if you have tried it, please say where and how in
[Who uses clifr?](https://github.com/jlruedab/clifr/discussions/5).

## Build

To install from packages, see the [installation guide](install.md).

Two binaries, Go 1.26 or newer (go.mod pins toolchain go1.27.5, which an older
`go` downloads by itself):

    CGO_ENABLED=0 go build -o clifrd ./cmd/clifrd   # the recorder: static, pure Go
    go build -o clifr ./cmd/clifr                   # the CLI: DuckDB, needs cgo and g++

The recorder runs on the recorded server. The CLI may run anywhere the data
directory is readable or copied to.

Packages (x86_64): `packaging/build.sh` (needs docker; `DOCKER="sudo docker"`
if only root may use it) writes `clifr` and `clifrd` as .deb and .rpm into
`dist/`. clifr is built in a Rocky Linux 8 container with gcc-toolset-13, so
it needs only glibc 2.28 (built on a current distribution it would need its newer glibc, 2.43 on Ubuntu 26.04);
clifrd is static. The packages carry the man pages (generated from the
help texts), bash completion, the unit, the sysusers file, `/etc/clifr/clifrd.yml`
and the sos plugin. `packaging/test.sh [BUNDLE]` installs them with sos in
Ubuntu 22.04 and 24.04 and Rocky Linux 8 and 9 containers and checks them
(versions, files, the clifr group, the sos plugin, `clifrd doctor` on this
kernel, a query of BUNDLE, removal); the service itself is not run there.
The .deb enables and starts clifrd on install (Debian's convention), the
.rpm does not (presets: `systemctl enable --now clifrd`; on openSUSE install it
with `zypper install --allow-unsigned-rpm`); purging the .deb
deletes the recording. Licenses: `AGPL-3.0-only` (clifrd also `GPL-2.0-only OR
BSD-2-Clause` for its eBPF programs, whose sources it ships); each package has
`LICENSE`, `LICENSING.md` and `THIRD_PARTY_NOTICES` (from what the binary links:
`packaging/notices.sh`; DuckDB's bundled libraries from
`packaging/notices/duckdb-<version>.txt`) in `/usr/share/doc/`.

Tested kernels (packages in KVM guests, 2026-10-20, `packaging/vm.sh`):
Rocky Linux 8.10 (4.18, SELinux enforcing), AlmaLinux 9.8 (5.14, enforcing),
Ubuntu 22.04.5 (5.15), and the development machine's 7.0 (openSUSE Leap 16.0,
6.12, on 2026-12-27: see [Status](#status)): `--test-ebpf` 21/21 in all
three attach modes, e2e and the small ground truth pass (43/43), the service records
with no SELinux denials (clifrd runs unconfined: no policy module is needed).

Kernel: Linux with BTF at `/sys/kernel/btf/vmlinux` (RHEL 8.2+/9, Ubuntu
22.04+, openSUSE Leap 16 and Tumbleweed). The eBPF objects are committed and load unchanged on any such kernel
(CO-RE); clang is needed only after editing a `.bpf.c` file
(`go generate ./internal/bpfproc ./internal/bpftcp`; apt packages clang-18,
llvm-18, libbpf-dev).

Dependencies: `cilium/ebpf`, `parquet-go/parquet-go`, `duckdb/duckdb-go` (CLI
only), `godbus/dbus/v5` (pure Go: systemd's units), `golang.org/x/sys`.

## Recording

Every setting, the configuration file and the unit's limits are explained in the user guide's
[Configuration](userguide.md#6-configuration) section.

    sudo ./clifrd --data-dir /var/lib/clifr
    sudo ./clifrd --test-ebpf        # load the programs, trigger every event type, report

| Flag | Default | Meaning |
|---|---|---|
| `-C`, `--config` | /etc/clifr/clifrd.yml | settings file; a missing default file is not an error |
| `-D`, `--data-dir` | /var/lib/clifr | the Parquet data directory |
| `--interval` | 30s | sample processes (and, at least that often, the system-wide counters) |
| `--sys-interval` | 10s | system-wide counters (uptime, vmstat, mpstat, iostat, free), at most `--interval` |
| `--proc-io` | true | per-process I/O counters (`/proc/<pid>/io`, and its threads' own for iotop), read when the process used CPU since its last sample (its CPU ticks or its main thread's run time in ns changed) and at every fd walk |
| `--fd-interval` | 120s | walk the processes' open files |
| `--keyframe-interval` | 5m | full socket dump: queues, UDP, check of the event stream |
| `--flush-interval` | 5m | write buffered rows to Parquet (a crash loses at most this much) |
| `--flush-rows` | 400000 | also write once this many rows are buffered |
| `--early-flush` | 30s | after an OOM kill, a kernel message that often comes before a crash (hung task, I/O or file-system error, crit level or worse) or SIGUSR1: write at the next sample if the last write is this old (0 = never early) |
| `--flush-bytes` | 16M | also write once the command lines and file names buffered add up to this (rows count alike, but any user can give every process 64 KiB of arguments; a flush needs about three times its data in memory while it writes); `0` = not by size |
| `--retention` / `--max-size` | 72h / 2G | delete old data; the oldest hours go first above the size cap (`0` = none) |
| `--gc-heap-target` | 256M | heap size up to which garbage is collected at Go's default rate (GOGC 100); above it more often, down to GOGC 50; `0` = always 50; `GOGC` or `GOMEMLIMIT` in the environment turn the tuning off |
| `--cpu-budget` | 2% | of one core over `--budget-window` (5m); above it the fd interval doubles (up to 1h) if the fd walks are at least a quarter of the recorder's CPU, and either way a guard event is recorded |
| `--events` | auto | process events: eBPF, else the kernel proc connector (OOM kills then from the kernel log), else none |
| `--tcp` | auto | TCP from eBPF events, else a socket dump every interval |
| `--tcp-traffic` | true | each process's TCP traffic for `nethogs` (schema 21): the kernel's byte and segment counters of every connection, read at process samples (one socket dump for IPv4 and IPv6, at most 150 ms; spaced out where reads keep taking over 15 ms, keyframes' dumps reused) and at its close (eBPF), put on its owner and on the device it is routed through |
| `--fd-mode` | held | open files held across two walks and deleted files; `all` = every fd |
| `--verify-every` | off | also save the real tools' output at checkpoints, for `clifr verify` |
| `--bpf-stats` | off | measure the eBPF programs' own run time (shown by `clifr info`) |
| `--max-files-per-process` | 131072 | a process holding more open files is not tracked (any user can hold half a million; a `files_capped` guard event names it; its TCP connections still come from events); `0` = no limit |
| `--max-cmdline` | 64K | bytes of each command line stored; longer ones are cut (any user can start processes with megabytes of arguments) and counted as `cmdline_cut` in `clifr info`; `0` = all |
| `--memory-guard` | 384M | live Go heap above which the recorder sheds data rather than reach the unit's `MemoryMax`: command lines are cut to 4K and the open files of the processes holding the most are no longer tracked (half of all entries; again after `--budget-window` if still above); a `memory_shed` guard event says so, `memory_ok` when the heap is below 3/4 of it; `0` = off |
| `--event-budget-processes` | 4000 | process events (fork, exec) a second recorded in full, counted over 10 s windows; above it, without `/proc` reads and with the command line cut to 256 bytes. See [Event budget](#event-budget); `0` = no limit |
| `--event-budget-processes-max` | 10000 | process events a second recorded at all; above it only counted, by user and command, in an `events_shed` guard event; `0` = no limit |
| `--event-budget-cmdline` | 1M | command-line bytes a second recorded in full; above it cut to 256 bytes; `0` = no limit |
| `--event-budget-connections` | 5000 | new TCP connections a second recorded; above it only counted, by process and address, in an `events_shed` guard event; `0` = no limit |
| `--event-budget-retransmits` | 1000 | TCP retransmits (and tail loss probes) a second recorded; above it only counted, in the kernel, in an `events_shed` guard event; `0` = no limit |
| `--protect-files` | on | make finished files immutable (`chattr +i`; the integrity log append-only), so an accidental `rm -rf` leaves them, root's too; clifrd clears the flag before it compacts or expires a file. Checked with `rm -rf --no-preserve-root /` on ext4 and XFS (2026-12-13). Against accidents, not an intruder with root; `clifrd unprotect` undoes it, `--protect-files=false` turns it off; `clifrd unprotect` before going back to a version older than 0.5.0 |
| `--redact` | none | regular expression masked (as `***`) in command lines before they are stored; repeatable; with capture groups only the groups are masked |
| `--live-socket` | auto | Unix socket on which `clifr --now` asks for a sample and `clifr events --follow` reads events: `auto` (`/run/clifr/live.sock` under the systemd unit, none when clifrd is run by hand), `off` or a path; mode 660, for root and the `clifr` group |
| `--metrics` | off | serve Prometheus metrics at `ADDR/metrics` (e.g. `127.0.0.1:9100`; other addresses need TLS from `--metrics-tls-config`): Node Exporter's names for CPU, memory, load, disks, network interfaces, file systems and pressure, and `clifr_*` for the recorder itself; from the last sample (no file read per scrape). Under the systemd unit it also needs the drop-in `/usr/share/clifr/clifrd-metrics.conf`; if the port cannot be opened clifrd logs it and records without metrics |
| `--metrics-tls-config` | none | TLS and basic authentication for `--metrics`, in Node Exporter's web configuration format (its `--web.config.file`: `tls_server_config`, `basic_auth_users`, `http_server_config.headers`); reloaded when the file or its certificates change |
| `--serve` | off | serve the recording's files to `clifr --host` on another machine at `ADDR` (e.g. `:8443`): every request needs a token (`clifrd token new`), and TLS with clifrd's own self-signed certificate (made at first start, its fingerprint logged; clifr pins it) except on a loopback address. Under the systemd unit it also needs the drop-in `/usr/share/clifr/clifrd-serve.conf`; if it cannot serve (no token, the port) clifrd logs it and records anyway |
| `--serve-tokens` | /etc/clifr/serve-tokens | the accepted tokens' SHA-256, one per line (`clifrd token new|list|revoke`); mode 600, owned by clifrd's user |
| `--serve-tls-dir` | DATA-DIR/serve-tls | clifrd's TLS key and certificate for `--serve` |
| `--serve-tls-config` | none | your own certificate for `--serve` instead of the self-signed one, in Node Exporter's web configuration format (its `tls_server_config`; may be the file of `--metrics-tls-config`): `clifr --host` checks it with `--tls-ca` or the system's CAs instead of pinning it |
| `--log-level` | info | error, warn, info or debug |
| `-v`, `--version` | | print the version and exit |
| `--duration`, `--proc-root`, `--pprof-dir` | | stop after a time; fixture tree for tests; the recorder's own profiles |

Settings can also be given in the configuration file; `deploy/clifrd.yml`
lists them with their defaults (`data_dir`, `retention`, `max_size`,
`protect_files`, `log_level`, `intervals: process, system, files, keyframe, flush`,
`collectors: process_events, tcp, files, process_io`, `cpu_budget`,
`gc_heap_target`, `max_cmdline`, `max_files_per_process`, `memory_guard`,
`event_budget: processes, processes_max, cmdline_bytes, connections, retransmits`, `redact`: a list of patterns; the example masks password
and token options, URL credentials and `key=value` secrets). A flag on the
command line overrides the file, and `CLIFR_DATA_DIR` its `data_dir`.
Unknown settings are rejected. `memory_limit` of the product spec is not
accepted: a Go memory limit near the live heap makes the collector run
continuously (11% of one core at 100,000 connections), so the soft setting
is `gc_heap_target` and the hard limit the unit's `MemoryMax`. clifrd does
set Go's memory limit to 80% of its cgroup's limit (614 MiB under the
shipped unit, logged at start; not with `GOGC` or `GOMEMLIMIT` in the
environment): far above the live heap, which the memory guard keeps near
384 MiB, it only stops uncollected garbage from reaching `MemoryMax` (an
attack took the recorder to 700 of 768 MiB without it, 595 with it; at the
busy load no difference, 2026-11-10).

What is recorded:

- **Processes**: pid and start time, ppid, uid, comm, command line, tty,
  executable; state, CPU time, RSS, VSZ, threads and I/O counters per
  sample, written only when they change. fork, exec and exit come from eBPF, so a process shorter
  than the interval is recorded with exact start and end, exit code and
  signal, up to the [event budget](#event-budget); for a process killed by a signal, who sent
  it (a process's pid, uid and command, or the kernel; since 2026-11-20, with eBPF's `tp_btf`
  programs: Rocky 8.10, Alma 9, Ubuntu 22.04 and later tested; not with classic tracepoints or
  the proc connector). OOM kills are recorded with the victim's RSS. Since
  schema 18 also each exec's CPU and every exec that failed (the error, the file
  name tried and its arguments as BCC's execsnoop reads them).
- **TCP connections**: every state change from eBPF (up to the [event budget](#event-budget)), with the owning process
  and fd, the direction, the application's close, time-wait start and end,
  retransmits and resets; since schema 18 each retransmit and tail loss probe on
  its own (time, state, sequence number), up to the event budget. A full socket dump every 5 minutes (keyframe) adds
  queues and UDP sockets and checks the event stream against the kernel.
- **Open files**: an fd is stored when two consecutive walks of its process
  see it; deleted files at once. A process whose fd count did not change is
  not read again, except on every fifth walk.
- **Mounts**: mount, unmount and remount events of the recorder's namespace,
  with mount and file-system options, device, root, position in mountinfo,
  loop backing file and libmount's userspace options.
- **File-system usage**: statfs of every mounted file system at each sample
  (in a goroutine of its own, so a hung network file system cannot stall the
  samples), written when it changed. A mount whose statfs does not return
  within 1 s is skipped until it does (guard events `statfs_stuck`,
  `statfs_ok`): the others are still measured, and `clifr df` keeps its last
  usage with a header line saying since when it has not answered.
- **Logins** (since 2026-11-20): every record of `/run/utmp`, or systemd-logind's
  sessions where there is no utmp (user, terminal, seat, remote host, session leader, start
  time), within a second of a change, and each session terminal's last access and mode. For
  `who`, `w`, `last` and the user count of `uptime`, `w` and `top`.
- **System-wide counters**, every `--sys-interval` (10 s): `/proc/stat` (per CPU),
  `loadavg`, `meminfo`, the paging counters of `/proc/vmstat` and
  `/proc/diskstats`, as the kernel's raw cumulative values.
- **The recorder itself**: per sample its CPU, RSS, data size, phase
  durations and rows written; events and drops per source; guard-rail events.

Entities are stored as time ranges (first seen, last seen), not snapshots.
`/proc/*/environ` is never read. Nothing is sent over the network. Command
lines are masked with the `redact` patterns before they are stored (from
/proc, exec events and inherited ones alike; also the real tools' output
saved for `verify`); mount options and file names are not. clifr's own
secrets are masked whatever the patterns: a sealing verification key
(`cs1-...`) and a `--serve` token (`clifr_...`) given on a command line.

Guard rails: a sample that overruns the interval makes the next one skip
(recorded); a process vanishing mid-read is handled; SIGINT/SIGTERM close
every open row; after a crash, open rows end at the last sample before the
last flush.

### Event budget

Any user can start processes and open TCP connections as fast as the machine
allows. In a 4-CPU VM an unprivileged loop started 11,600 processes a second
(fork and exec of `/bin/true` with a 4 KB argument) and a second one opened 30,700
loopback connections a second. Without a limit, each of those events cost the recorder
a `/proc` read and a copy of its command line, held until the next sample and
then until the next flush: the recorder grew by 45 MiB a second, reached
its unit's `MemoryMax` (768M) within 20 seconds and was OOM-killed, again at every
restart, losing each time the minutes not yet written (2026-11-11). The
event budget bounds what such a flood costs. Above it, the recorder records
less detail about the flood and records the flood itself.

Events are counted in 10-second windows, so a burst (a parallel build
starting, a reconnect storm) is averaged rather than cut at its first
second. Within a window:

| | Recorded in full | Above it | Only counted |
|---|---|---|---|
| Process events (fork, exec) | the first 4,000 a second (`processes`), while their command lines add up to at most 1 MiB a second (`cmdline_bytes`) | up to 10,000 a second (`processes_max`): pid, parent, user, command name, times, exit status, the command line's first 256 bytes; no `/proc` reads (with the proc connector, which reports only pids: `stat` and `status` are read, and no command line) | above 10,000 a second |
| New TCP connections | the first 5,000 a second (`connections`), with every state change | (no middle tier) | above 5,000 a second |
| TCP retransmits and tail loss probes | the first 1,000 a second (`retransmits`; counted per second, in the kernel) | (no middle tier) | above 1,000 a second (the connection's own retransmit count stays exact) |

> **Important: TCP retransmits and the size of the recording.** Since schema 18 clifrd stores
> every TCP retransmit and tail loss probe as a row, up to `--event-budget-retransmits` (1,000)
> a second. A healthy network makes few, but a lossy link, a failing switch port or an
> overloaded peer can keep that rate up for hours. Measured on 2026-12-08 (desktop, 5 minutes,
> 32 bulk TCP connections over a loopback with 2% packet loss, about 4,100 retransmits a
> second): clifrd stored 900 a second, 6.9 bytes each on disk, about **22 MB an hour or 0.5 GB a
> day** while it lasts, against about 22 MB a day for the whole recording of an idle desktop.
> Connections to many different peers compress less and take more. The same run used 0.77% of
> one core instead of 0.40%, and 109 MiB of memory on average (161 MiB at most) instead of 70.
> The 2 GB cap still holds: a quiet machine keeps its 72 hours even at that rate, but a busy one
> reaches the cap sooner and keeps fewer hours. To spend less, lower `--event-budget-retransmits`
> (100: about 2.2 MB an hour at most). The counters stay exact whatever the budget: each
> connection's retransmit count (`ss` over a range) and the kernel's (`nstat`); only the
> per-retransmit lines of `clifr tcpretrans` are capped, and a header line says when.

- **What "only counted" keeps.** Each sample with events above a budget
  writes one `events_shed` guard event. It holds the counts in each tier,
  the budget, and the five users and commands (processes) or processes,
  ports and peers (TCP) that caused most of them. It is in
  `clifr events --type guard`, in `clifr info`'s guard events, and in
  `recorder_stats` as `process_events_lite`, `process_events_shed`,
  `process_events_dropped`, `tcp_conns_shed`, `tcp_conns_dropped` and
  `tcp_retrans_shed` (retransmits: the count only, no peers). The
  lists that would otherwise claim to be complete say they are not: `clifr
  events`, `life`, `ps` over a range, `ss --list` and the TCP range views
  print an `incomplete:` line naming the time span.
- **A process is kept or dropped whole.** The decision is made at its
  fork. The exec and exit of a process born while events were only counted
  are dropped too (for an hour), and the exec of a process recorded at
  its fork is kept, at worst cut. A process the budget dropped is still
  in every sample that sees it alive, so a long-lived one is not lost;
  only its exact start and its exit code are. A TCP connection is the same:
  its later events are dropped with it, and one still open at a keyframe
  is adopted from that dump. Listening sockets are always recorded.
- **Why these numbers.**
  - *4,000 process events a second (2,000 commands, a fork and an exec
    each):* eight times the heaviest benchmark profile ("extreme", 250
    processes a second). A full rebuild of this repository on the 22-CPU
    development machine (`go build -a`, empty cache, 11 s) peaked at 1,445
    forks a second, about 2,900 fork and exec events, and averaged 450:
    within the full budget even before the 10-second window averages it.
    A Linux 7.0 kernel build on the same machine (`make defconfig`, then
    `make -j22`, 173 s, 2026-11-25) started 34,800 processes: 200 a second on
    average, 827 in the busiest second and 401 a second over the busiest
    10-second window (about 800 fork and exec events a second, a fifth of
    the budget). Nothing was dropped, skipped or shed; the recorder's CPU
    over those minutes was 2.3% of one core, above its 2% target (a
    `budget_exceeded` guard event).
    The budget is applied after the kernel's ring buffer (4 MiB for process
    events), so a short burst could fill that buffer first. Bursts of 2 seconds on
    the same machine (2026-11-26; fork and exec of `/bin/true` with a 200-byte or
    4 KiB argument, 8 or 22 workers) reached 24,000 to 25,000 processes a second,
    75,000 kernel events a second and all the 22 busy CPUs could start, and
    dropped nothing, with the 4 MiB buffer as with 16 MiB; the 10-second window
    kept them lite, none shed. Machines with many more CPUs feeding the one
    reader are not tested.
  - *10,000 a second at most:* this sets most of the recorder's memory
    during a flood. A process is three queued events of 264 bytes each,
    plus its command line. The events are applied every 5 seconds, and
    finished processes become rows that wait for the next write (at most
    `--flush-bytes` of command lines). The limit keeps that within the
    unit's memory with room for the rest (measured below); the memory rule
    that follows is the hard bound.
  - *1 MiB a second of command lines:* any user can pass 64 KiB of
    arguments to every process. 1 MiB a second is about 30 MB per
    sample interval. On the development desktop over 24 hours (45,658
    processes) command lines had a median of 73 bytes and a mean of 310;
    a tenth were over 1 KB (git, gcc's collect2 and ld, shell scripts).
    So on a busy build machine this is the limit reached first, at about
    1,000 such commands a second. Above it, those keep their first 256
    bytes: the program and usually its first options.
  - *5,000 new TCP connections a second:* twice the "extreme" profile.
    A connection is a 128-byte row plus about five 40-byte transitions.
    A busy load balancer or web server can legitimately exceed this; raise
    it there, together with `--max-size`.
- **Measured** (2026-11-11, VMs with 4 CPUs, the shipped unit; 3 minutes of
  each flood as an unprivileged user; the process flood gives every
  process a different 4 KB argument, so nothing compresses):

  | | Process flood | Recorder | TCP flood | Recorder |
  |---|---|---|---|---|
  | Before the budget, Alma 9, eBPF | 11,600/s | OOM-killed after 20 s, again at every restart | 30,700/s | OOM-killed twice |
  | Alma 9, eBPF | 8,700/s | 20% of one core, RSS at most 366 MiB | 30,000/s | 4–8%, RSS at most 548 MiB |
  | Rocky 8 (4.18, cgroup v1), eBPF | 6,200/s | 22%, RSS at most 360 MiB | 31,200/s | 4–5%, RSS at most 497 MiB |
  | Alma 9, proc connector | 8,200/s | 33%, RSS at most 652 MiB | 30,200/s | 6%, RSS at most 585 MiB |

  No restarts and no skipped samples in any run with the budget; one
  `events_shed` guard event per sample named user 1000's `flood` and
  `true`, or the process and port, as the senders. After each flood the
  recorder's CPU fell back to 0.1–0.3%. With the proc connector each event
  costs `/proc` reads, so a process flood takes the heap to the Go memory
  limit (614 MiB) and the memory guard takes over; the cgroup, counting
  page cache, reached 763 of 768 MiB, which the kernel reclaimed. That is
  the closest margin measured: prefer eBPF on machines where a user could
  flood.

  At the busy benchmark load nothing reaches the budget, and it costs
  nothing measurable. A/B under the shipped unit on the development machine
  (ab-budget-20261111-1312, 2 runs each, 600 s measured): before, 2.18 and
  2.51% of one core, RSS at most 368 and 363 MiB; with the budget, 2.23 and
  2.16%, 353 and 357 MiB. pgbench ran at 80,000 tps with p99 0.132 to 0.140 ms
  in all four runs; there were no `events_shed` events and no skipped samples.
- **Memory overrides the rates.** While the recorder's heap is above
  `memory_guard` (384 MiB), new processes and connections are only counted,
  whatever the rate (checked every 100 ms), and the `events_shed` event says
  how many were for that reason. The rates are estimates of memory; this rule
  is the bound. It held when the rates alone did not: with the rates only,
  a flood of processes with unique 4 KB arguments still took the recorder to its
  `MemoryMax`, where it stopped making progress without being killed.
- **Between samples.** Queued process events are applied every 5 seconds,
  as TCP events already were, and exited processes are handed to the store
  then. Applying a sample interval of a flood at once made the heap jump by
  hundreds of MB at every sample. At the first sample after a flood the
  recorder returns the freed memory to the system (Go would keep it: one
  test left the recorder at 536 MiB idle).
- **Backstops.** The process event queue is kept in chunks of 4,096
  events. A single slice of hundreds of thousands of events was copied into
  one twice its size at every growth, and the heap reached 1.2 GB with 300
  MB live. Both event queues are capped (500,000 events each); events a full
  queue refuses are counted in an `events_lost` guard event. The store
  writes early when the buffered command lines and file names reach
  `--flush-bytes` (16M), as it does at `--flush-rows`. A flush of unique
  command lines needs about three times their size while it encodes them.
- **Writing large hours.** Every Parquet file is written in row groups of
  at most about 32 MiB (estimated from the rows' strings). The Parquet
  library keeps a whole row group in memory until it writes it. Compacting
  a flood's hour as one row group (94 MB on disk of nearly random command
  lines) took the recorder past its `MemoryMax` five minutes after every
  start, when it tried again: an OOM loop. Now it compacts that
  hour within 116 MiB. Compaction also waits while events are above the
  budget or the heap is within 128 MiB of the memory guard (above 256 MiB
  with the default 384M; half the guard when it is smaller), and tries
  again at the next write. In one test, compacting a flood's hour right as the
  flood ended was what crossed the limit. During a long flood, the hour's
  small files stay until it ends.
- **What the budget does not do.** It bounds memory and CPU, not disk. A
  flood that stays just under the budget still writes rows for every event,
  and `--max-size` (2G) then deletes the oldest hours to make room, so a
  long flood shortens the history kept. On Rocky 8, three minutes of the
  process flood wrote 41 MB of `processes` rows and three minutes of the
  TCP flood 12 MB of connections and transitions: sustained, about 830 MB
  and 230 MB an hour, so a process flood of two and a half hours would push
  everything older out of the default 2G. Size `max_size` for the event
  rates you expect, and alert on `events_shed` (it is a `clifr_guard_events`
  metric with `--metrics`).
- **Setting it.** Set it under `event_budget:` in `clifrd.yml` or with the
  `--event-budget-*` flags. `0` turns a limit off; the memory backstops
  stay.

### As a service

`deploy/clifrd.service` runs the recorder with Nice=10, the idle IO class,
CPUWeight=10, CPUQuota=50%, MemoryMax=768M, a read-only filesystem except its state
directory, only the capabilities it needs (listed in the unit; kernels
before 5.8 need CAP_SYS_ADMIN for eBPF) and a system-call filter (systemd's
`@system-service` set plus `bpf` and `perf_event_open`, all clifrd was seen to
use; a call outside it fails with EPERM):

    # or install the clifrd and clifr packages (see Build), then only the last two lines
    sudo install -m 0755 clifrd /usr/sbin/ && sudo install -m 0755 clifr /usr/bin/
    sudo install -D -m 0644 deploy/clifrd.yml /etc/clifr/clifrd.yml
    sudo install -D -m 0644 deploy/clifr-sysusers.conf /usr/lib/sysusers.d/clifr.conf && sudo systemd-sysusers
    sudo install -m 0644 deploy/clifrd.service /etc/systemd/system/
    sudo clifrd doctor            # what this system supports: the recording level
    sudo systemctl daemon-reload && sudo systemctl enable --now clifrd

The recording holds every user's command lines: the unit keeps it readable
by root and the `clifr` group only (directories 0750, files 0640); add an
administrator with `usermod -aG clifr NAME` to use `clifr` without root.
`clifrd doctor` loads the eBPF programs and closes them again, reads each
source once and prints what works and the resulting recording level (full,
reduced or sampling only); it records nothing.

MemoryMax is about 1.5 times the highest memory measured in the benchmark
(502 MiB with 100,000 connections). The CPU is limited by a low weight, not
a tight quota: the workload gets the CPU whenever both want it, and the 50%
quota only stops a runaway recorder (the recorder's own guard rail keeps its
average within a 2% budget). The unit had CPUQuota=5% until 2026-10-25. Its
work comes in bursts (fd walks, the hourly compaction: p95 over 5 s about 8%
of one core at the busy load), and 5% throttled them even on an idle
machine. At the busy load (`bench/results/units-20261025-1115`, 3 runs each)
it was throttled for 387–636 of 900 s, skipped samples and in one run
dropped 98,593 TCP events (4,755 connections repaired from keyframes);
with the current limits there were no drops or skipped samples, the same
CPU (1.94% of one core) and memory (277 / 321 MiB) as without limits, and
pgbench within noise.

## Querying

Task-oriented examples (a slow afternoon, suspicious activity, a crash, an OOM kill, high load
without CPU use...) are in the [user guide](userguide.md#4-use-cases).

`clifr` takes its own options and then the command to reconstruct, quoted,
in the real tool's syntax. `clifr help` lists the commands, `clifr help
COMMAND` the options each supports; any other option is rejected. The
resolved time and time zone and other informational lines go to stderr.

To find the moment first, `clifr tui` browses a window in the terminal (the last hour by
default): CPU, memory, load, I/O pressure, processes and forks over time with OOM kills, boots, logins, failed
units and a VM's memory balloon changes marked, and a pane with `top`, `ps`, `ss`, `lsof`, `events` and a dozen other commands at a
cursor moved sample by sample (z and Z zoom), filtered with a regular expression (`/`); two marks compare
moments as `clifr diff` does. See the user
guide's [clifr tui](userguide.md#browsing-a-window-clifr-tui).

    clifr --at "02:45" "ps aux"
    clifr --at "02:45" "ps -ef"
    clifr --at "02:45" "ps -u postgres -o pid,rss,etime,args"
    clifr --since yesterday --until today "ps aux"
    clifr --at "02:45" "ps auxfwww"
    clifr --at "02:45" "pstree -lp"
    clifr --at "02:45" "top -b -n 1"
    clifr --at "02:45" "date --utc"
    clifr --at "02:45" findmnt
    clifr --at "02:45" "ss -s"
    clifr --at "02:45" "uname -a"
    clifr --at now "last -F reboot"
    clifr --at "02:45" "nstat -zas"
    clifr --at "02:45" "netstat -s"
    clifr --at "02:45" "ip -s -d link"
    clifr --at "02:45" "ip -o addr"
    clifr --at "02:45" "ip route show table all"
    clifr --at "02:45" "ip -6 rule list"
    clifr --at "02:45" "dmesg -T"
    clifr --at "02:45" "systemctl list-units --failed"
    clifr --since "02:00" --until "02:05" nstat
    clifr --at "02:45" "df -aliT -x autofs"
    clifr --since "02:00" --until "02:10" --samples "top -b -c -o %MEM"
    clifr --at "2026-10-12 13:28:34" "ss -tanp dport = :5432 and dst 10.0.0.0/24"
    clifr --at "13:28" "ss -ltn"
    clifr --since "2026-10-12 13:00" --until "2026-10-12 14:00" "ss -tanp"
    clifr --at "13:28" "netstat -tulpn"
    clifr --at "13:28" "lsof -p 4242"
    clifr --at "13:28" "lsof -a -i -u postgres"
    clifr --at "13:28" "free -h"
    clifr --at "13:28" "df -h"
    clifr --at "13:28" "mount -t ext4,xfs"
    clifr --since "1 hour ago" events
    clifr diff --at "14:00" --at "14:20" "ss -ltnp"
    clifr --since "2026-10-12" --until "2026-10-12 06:00" "life --name 'backup|rsync'"
    clifr --since "2 hours ago" oom
    clifr --at "13:28" mounts
    clifr --since "13:00" --until "13:10" "vmstat 60"
    clifr --since "13:00" --until "13:10" --samples -e 1m "iostat -x"
    clifr --at "13:28" "mpstat -P ALL"
    clifr --at "13:28" uptime
    clifr info
    clifr verify                 # needs a recording made with --verify-every (clifrd.yml: verify_every)
    clifr export tcp_conns       # one table as CSV

Options: `-a/--at TIME`, or `-S/--since TIME` with `-U/--until TIME`
(default now); `-T/--tz ZONE`; `-D/--data-dir DIR` (default
`/var/lib/clifr`), or `-H/--host HOST` with `--token TOKEN` (another host's
recording from its `clifrd --serve`; `--tls-fingerprint` pins its certificate
without a terminal, `--tls-ca FILE` checks a CA-signed one); `--style STYLE`; `-j/--json`;
for ranges `--summary` (default), `--changes`, `--samples`, `--list`
(ss, netstat), `-e/--every DUR`, `-n/--number N`. TIME is `YYYY-MM-DD HH:MM[:SS]`, `YYYY-MM-DD`, `HH:MM`
(today), `today`, `yesterday`, `now`, or relative (`-30m`, `2 hours ago`).
`CLIFR_AT`, `CLIFR_SINCE`, `CLIFR_UNTIL`, `CLIFR_TZ` and `CLIFR_DATA_DIR` set defaults
(a time given on the command line replaces the time variables).
A command can also be given unquoted after clifr's options
(`clifr --at 13:28 ps aux`).

Tool versions differ between distributions, and some print the same data
differently. clifr prints as the recorded host's own tools do, so its output
agrees with them and with that host's sosreports: clifrd records the
distribution (`/etc/os-release`) and clifr picks the style of its tools.
Checked with `clifr verify` in VMs: RHEL 8 (`free`/`top` "used" as total -
free - buff/cache, `df` lists devtmpfs and squashfs, `lsof` without unix
socket state, `vmstat`'s since-boot rates per CPU-second, `iostat` in
sysstat 11's layout), RHEL 9 (`df` and `vmstat` as RHEL 8, the rest current)
and Ubuntu 22.04 (`free`/`top`, `lsof` and `vmstat` as RHEL 8), Ubuntu
24.04, Debian 13 and RHEL 10 (`df` as RHEL 8, `uname -p` "unknown"), and
openSUSE Leap 16 (`df` as RHEL 8, GNU coreutils' `uptime`, `wtmpdb`'s `last`) and
Tumbleweed (snapshot 20261225: as Leap 16, and its newer `w`, `ps f`,
`netstat -s`/`-i`/`-ie` and `lsof`; not `atop` 2.13's columns or the new lines of
`lscpu` and `lsmem`). Other
distributions, and recordings made before 2026-10-21, get the current tools'
style. `--style rhel-8|rhel-9|rhel-10|ubuntu-22.04|ubuntu-24.04|debian-13|opensuse-leap-16|opensuse-tumbleweed|current` (or `CLIFR_STYLE`)
chooses one; a line on stderr says when a style other than current is used.

- `ps aux`, or `-e`/`-p`/`-u`/`-C` with the default format, `-f` or
  `-o COLUMNS` (pid, ppid, uid, user, comm, args, cmd, rss, vsz, %cpu, %mem,
  c, ni, nlwp, s, stat, lstart, start, stime, etime, etimes, time, tty, f,
  pri, priority, rtprio, cls, psr, minflt, majflt, wchan, label;
  `KEY:WIDTH`, `KEY=HEADING`), with procps's headings, widths and overflow.
  Over a range (aux or -e): one row per command with first and last seen,
  runs, peak %CPU and RSS. `ps auxf` draws the process tree in COMMAND as
  procps does (init's children at the top level, kthreadd's tree first);
  `ps auxZ` adds the security label (SELinux context, AppArmor profile);
  `ps alx` is the BSD long format (F, PRI, NI, WCHAN). WCHAN is re-read
  when the process used CPU since the sample before, the label and cgroup
  when it is first sampled, at an exec and every fd walk (recorded since
  2026-10-22: `-` before). `--container CONTAINER` (clifr only; an id or
  its first 4+ digits, a name, a pod, NAMESPACE/POD/CONTAINER or an LXC
  name, as `ss -N` takes it) keeps one container's processes, by their
  recorded cgroup; alone it lists all of them, with `-p`/`-u`/`-C` those
  that also match. PIDs are the host's; processes only seen through
  exec/exit events have no cgroup and are left out. Needs `--at`,
  `--samples` or `--changes`.
- `atop [-m|-d|-s|-v|-c] [INTERVAL [COUNT]]`: atop's screens into a pipe as root.
  At `--at`, its first screen (since boot, `atop 1 1`): its system
  lines (PRC, CPU and per CPU, CPL, MEM, SWP, PAG, PSI, LVM/MDD/DSK, NET) and every
  process with its totals since it started, the most CPU time first, in the
  default columns. The recorded host's atop decides the layout: 2.7.1 (EPEL on
  RHEL 8 and 9, Ubuntu 22.04), 2.10.0 (Ubuntu 24.04) or 2.12.1. When a process
  runs in its own UTS namespace under another host name, atop takes it for a
  container and adds a CID column, which can push RDELAY and BDELAY out of the
  80 columns (Ubuntu 24.04 cloud images: systemd-udevd and -timesyncd keep the
  image's name "ubuntu"); clifrd cannot read another namespace's host name
  (setns needs CAP_SYS_ADMIN), so clifr keeps the columns. It follows atop's own code (formats,
  priorities, which boxes fit 80 columns; packaging/notices/atop.txt). Values are
  those of clifrd's samples; a wireless interface's busy % shows `----` (atop asks
  the driver for its rate). Needs a recording of schema 12 for every line
  (committed memory, page tables, OOM kills, pressure, RDELAY of all threads).
  Over a range, `atop INTERVAL [COUNT]` as atop prints it: the screen since boot
  at `--since`, then one per INTERVAL seconds, each the increase between the
  samples at or before its bounds, with the processes active in it and those
  that exited in it (`<name>`, their CPU time up to their last sample); a
  process whose only change was a context switch or page fault without a CPU
  tick is not seen as active.
  The process views `-m` (memory), `-d` (disk), `-s` (scheduling), `-v`
  (various) and `-c` (command line) are atop's, with its columns, priorities
  and sort orders (memory, disk transfer, CPU); PSIZE is `0B` as in atop
  without `-R`. Thread sums (BDELAY, NVCSW, NIVCSW, TSLPI...), segment sizes and
  group names are recorded since schema 12. Against atop 2.12.1 here, all five
  views: the same columns and 511 of 511 processes, values within what moved
  between clifrd's sample and atop's reading.
  `clifr verify` compares it with real `atop [-m|-d|-s|-v|-c] 1 1` captures
  (`--verify-every`). Under the shipped unit those captures run without AF_INET
  sockets, so atop leaves out the network cards (it judges them with a socket's
  ioctls) and verify sets clifr's NET lines for them aside (cards known from the
  kernel's parent bus, Linux 5.15+).
- `iotop [-b] [-o] [-P] [-a] [-k] [-t] [-q...] [-n NUM] [-d SEC] [-p PID]... [-u USER]...`:
  the batch output of iotop 0.6, the Python iotop every distribution installs
  as `iotop`, in the recorded host's build: RHEL 8 and 9 ("Actual DISK READ",
  each line printed as Python bytes, `b'...'`), Ubuntu 22.04 (0.6-24) or
  0.6-42. At `--at`, one screen: the interval between the two process samples
  at or before T. Over a range, iotop's first screen (zeros) then one per `-d
  SEC` (default: every process sample; snapped to the samples), at most `-n
  NUM` screens. A process is listed when alive at both ends of an interval
  (new ones with zeros), as iotop sees processes at its refreshes. Threads are
  not recorded: every line is a process, as with `-P` (without `-P` a header
  line says so). DISK READ/WRITE are the increase of the process's threads'
  own I/O counters (`/proc/PID/task/*/io`, schema 13): what iotop adds up, not
  `/proc/PID/io`, which also holds the I/O of reaped children (a shell
  running `dd` would show the copy) and exited threads. PRIO is the recorded
  I/O priority (schema 13; `?dif` when the threads differ). IO % (and the
  sort by it) only where the host had delay accounting (RHEL 8's kernel, or
  `kernel.task_delayacct = 1`), from the block I/O delay at 10 ms
  resolution; SWAPIN is not recorded (taskstats only) and shows as `?`. It
  follows iotop's code (packaging/notices/iotop.txt). `clifr verify` compares
  it with a real `iotop -b -P -n 2 -d INTERVAL` that clifrd runs in the
  background at each checkpoint: on this desktop and in Rocky 8, Alma 9,
  Ubuntu 22.04 and 24.04 VMs (2026-11-22) every process matched and 99.4-100%
  were exact on every field; the rest are journal commits falling on either
  side of windows that start a fraction of a second apart.
- `nethogs [-t] [-v MODE] [-s] [-l] [-b] [-a] [-d SEC] [-c COUNT] [-P PID]... [DEVICE...]`:
  nethogs's screen as text (every process, `$COLUMNS` or the terminal's width)
  or, with `-t`, its trace output, as the recorded host's release prints them:
  0.8.8 (Alma 10, Debian 13; the caption's version as each build has it), 0.8.7
  (Alma 9, Ubuntu 24.04), 0.8.6 (Ubuntu 22.04) or 0.8.5 (Rocky 8: no `-l`, `-b`,
  `-P`, view modes 0 to 3). From the per-process TCP traffic clifrd records
  (`--tcp-traffic`, schema 21): the kernel's counters of each connection (payload
  bytes acknowledged and received, segments in and out, pure ACKs included), read
  at process samples and at each close, so short connections count too (nethogs
  itself often misses them: gone before it finds their process, they land in
  `unknown TCP`). A read walks the kernel's whole connection table (about 30 ms with
  40,000 connections): where reads keep taking over 15 ms (three in a row) clifrd spaces the reads out to cost
  10 ms a sample on average (every fourth or fifth sample at the busy load), and
  keyframes reuse their own dump. Totals stay exact (a closing connection brings its
  last counters); a long-lived connection's traffic then falls in the interval of the
  next read, and `clifr nethogs` says so in a header when its intervals are shorter.
  nethogs counts packets as captured; clifr adds each segment's
  headers (Ethernet where the device has one, IPv4 or IPv6, TCP with timestamps):
  within 1% on the transfers measured, bulk sends through TSO a few percent high.
  At `--at`, one refresh: the interval between the two process samples at or before
  T; over a range nethogs's first refresh, then one per `-d SEC` (default: every
  process sample). Rates are over each interval (nethogs: its last 5 s), totals
  (`-v 1`, `2`, `3`) from the first refresh; in the rate modes a process stays
  listed until its connections were idle 50 s, as nethogs drops them. TCP only, in
  the host's network namespace; UDP and forwarded traffic are not recorded. It
  follows nethogs's code (packaging/notices/nethogs.txt). `clifr verify` compares
  it with a real `nethogs -t -v 2 -d INTERVAL -c 2` on the host's devices (not
  bridge ports) that clifrd runs in the background at each checkpoint, as rates
  over each one's own window (nethogs refreshes on whole seconds): on this desktop
  and in Rocky 8, Alma 9 and 10, Ubuntu 22.04 and 24.04 and Debian 13 VMs
  (2026-12-22) every process matched within 10%; nethogs's screens, captured in
  tmux, were laid out the same (bench/nethogscheck.sh, bench/nethogscompare.py).
  On a host with bridged VMs nethogs names a guest's traffic by the tap device it
  saw first (vnet1), clifr by the bridge.
- `htop [-t] [-s COLUMN] [-u USER] [-p PID[,PID...]] [-C]` (`--at` only): htop's
  default screen as text, as the recorded host's release draws it (as root,
  no htoprc): 3.4.1, 3.3.0 (RHEL 9's EPEL, Ubuntu 24.04), 3.2.1 (RHEL 8's
  EPEL) or 3.0.5 (Ubuntu 22.04). The header (CPU bars laid out by the CPU
  count, Mem, Swp, Tasks, Load average, Uptime), the screen tabs, the column
  titles with the sort arrow, then every process, not cut at a screen's
  height and without the function key bar; lines are `$COLUMNS` wide, else
  the terminal's, else 80. %CPU and the CPU bars cover the interval between
  the process sample at or before T and the one before it (htop's refresh
  interval). Threads are not recorded: user threads are hidden, as with
  htop's `H` key (the Tasks line still counts them); kernel threads are
  hidden, as by default. It follows htop's code for 3.2.1 and later
  (packaging/notices/htop.txt); 3.0.5 is GPL-2.0-only, so its screen was
  written from its output only (`internal/query/testdata/htop/SPEC-3.0.5.md`).
  Checked against real htop captured in tmux beside a 5 s recording
  (`bench/htopcheck.sh`, `bench/htopcompare.sh`; 2026-11-22): this desktop
  (3.4.1, 22 CPUs) and Rocky 8, Alma 9, Ubuntu 22.04 and 24.04 VMs, seven
  screens each (default, `-t`, `-s PERCENT_MEM`, `-u root`, `-p 1`, `-C`, 80
  columns): every header line laid out the same, 2,115 process lines with
  USER, PRI, NI, Command and the tree drawing the same, the other columns
  within a sample's drift; 3.0.5's header also at 6, 12, 24 and 40 CPUs.
- `execsnoop [-T] [-t] [-x] [-U] [-C] [-q] [-M] [-u USER] [-n NAME] [-l LINE] [-P PPID]
  [--max-args N]`, `tcpconnect [-t] [-U] [-L] [-c] [-p PID] [-P PORT[,...]]
  [-4|-6] [-u UID]`, `tcpaccept [-T] [-t] [-p PID] [-P PORT[,...]] [-4|-6]`
  (`--since`/`--until` only): BCC's tools over a period, as the recorded host's
  release prints them (0.36 RHEL 9, 0.29 Ubuntu 24.04, 0.25 RHEL 8, 0.18 Ubuntu
  22.04), from the recorded events. execsnoop: one line per exec, also each exec
  a later exec of the same process replaced (`sh -c 'exec env X=1 prog'` gives
  three lines; recorded since schema 17, before only the last); the file name
  given to execve then the arguments, cut as execsnoop cuts them. `-x` adds the
  execs that failed, with their error (`-2`: no such file; a command run through
  a `PATH` search fails once per directory first), and `-C` the CPU, both recorded
  since schema 18 (`-C` and `-M` print in BCC 0.35's layout, the release that added
  them); `-q` knows the
  arguments' boundaries only for replaced execs whose arguments hold spaces (a
  header says so), and a last exec's trailing empty arguments are lost.
  tcpconnect: each connection that sent a SYN, refused ones too, IPv4-mapped
  ones as IPv4; `-c` its per-destination counts; `-d` (DNS) is refused.
  tcpaccept: each connection a process accepted, at the time it was
  established (tcpaccept prints when `accept()` returns, usually microseconds
  later). `tcptracer [-t] [-v] [-p PID] [-N NETNS] [-4|-6]`: C when a connection
  the host opened became established, A when one was accepted (at the same
  time as tcpaccept), X when the application closed a connected socket (refused
  connects too), in time order (tcptracer prints them as its per-CPU buffers
  deliver them); PID and COMM are the socket's owner, also for a close by
  another process holding it. Every network namespace, as the real tools see them; COMM is the
  process's name (BCC shows the calling thread's); connections with no known
  process (kernel sockets) are left out and counted in a header line. They
  follow BCC's Python code (Apache-2.0, packaging/notices/bcc.txt). Checked
  against BCC's own output in Rocky 8, Alma 9 and Ubuntu 22.04/24.04 VMs
  (2026-12-07): every tcpconnect, tcpaccept and tcptracer line the same; on 2026-12-08
  every `-x` failed-exec line and every `-C` CPU (Alma 9's 0.36; the others lack
  `-C`) the same; execsnoop the
  same apart from the replaced execs (those recordings were schema 16), the
  trailing empty arguments above and arguments BCC itself failed to read.
  BCC's `--cgroupmap` and `--mntnsmap` take a BPF map a live tracer reads and
  are refused; on all four tools clifr's `--cgroup PATH` (that cgroup and
  those below it, as `systemd-cgls` names them), `--mntns INODE` (`lsns -t
  mnt`) and `--container NAME|ID` (as `ps --container`) filter by the recorded
  ones instead. clifrd reads a process's cgroup and mount namespace when it
  first samples it: a process that lived between samples takes its nearest
  sampled ancestor's (a child starts in its parent's), but not through PID 1
  (systemd moves a child into its unit's cgroup before the exec); a header
  line counts the lines matched that way and those left out for want of
  one. Checked against BCC with pinned maps in Alma 9 (0.36) and Ubuntu 24.04
  (0.29), 2026-12-08: a systemd unit's cgroup and an `unshare -m` namespace,
  each with execs, connects and accepts, beside the same load outside both:
  every tcpconnect, tcpaccept and tcptracer line the same, and every
  execsnoop line but the known differences above.
- `tcpretrans [-l] [-c] [-s] [-4|-6]` (`--since`/`--until` only, recorded since
  schema 18): BCC's tcpretrans, as the host's release prints it (0.18: PID 6
  wide). One line per retransmit in every network namespace, in time order: the
  process running when it was sent (usually 0, a timer), the socket's family (an
  IPv6 socket talking to an IPv4 address is 6, with `::ffff:` addresses), its
  addresses, R (L: a tail loss probe, with `-l`), its state and with `-s` the
  segment's first sequence number; `-c` the counts per flow. clifrd records at
  most `--event-budget-retransmits` a second (1000; a header says when it shed
  some). Checked against BCC in Rocky 8 (0.25) and Alma 9 (0.36), 2026-12-08:
  all 16 captures the same, times, sequence numbers and `-c` tables included
  (BCC's tcpretrans does not compile on the Ubuntu 22.04 and 24.04 VMs' kernels).
- `pstree -p [-l] [-T] [-n] [-A|-U] [PID]`: psmisc's layout; threads are not
  recorded, so the tree is the one `-T` prints (`-p` is required: without it
  pstree merges identical subtrees). Over a range: one tree per sample with
  `--samples`.
- `date [-u|--utc] [-R]`: the moment asked for, in GNU date's C-locale
  format. `hostname [-s]`: the name at the last system sample (since
  schema 9; before, when the clifrd run started; `-f` is not recorded).
  `uname [-asnrvmpio]`:
  the kernel the run covering the moment recorded (since schema 3; `-p` and
  `-i` print the machine, as RHEL's and Ubuntu 22.04/24.04's coreutils do,
  or "unknown", as Debian 13's and Ubuntu 25.10+'s).
- Logins (recorded since 2026-11-20): clifrd keeps every record of
  `/run/utmp` and, where there is none (Ubuntu 25.10+, Debian 13), systemd-logind's
  sessions (`/run/systemd/sessions`: id, user, terminal, seat, remote host,
  leader, start time; not the device list or the environment), read at
  each system sample and within a second of a change (inotify), and each
  session terminal's last access, mode and device. About 20 µs a read.
  `who [-abdHlpqrstTu]`: GNU coreutils' who from utmp, uutils' from logind
  (one line per seat and terminal, PID 0, user ids as Ubuntu 26.04's who
  prints them: its AppArmor profile denies it /etc/passwd); Debian 13's GNU
  who reads logind itself, which does not know an ssh session's terminal:
  it guesses it (`sshd pts/0`, or `sshd` without one) from the owner and
  ctime of the devices in /dev/pts, which clifrd records since 2026-12-13
  (older recordings show `sshd`, a header says so); IDLE and `-T`
  from the terminal at T; a user record whose process was gone at T is left
  out, as who does. `w [-hsfoiup] [USER]`: procps 3.3 (RHEL 8/9, Ubuntu
  22.04: utmp, processes in pid order; RHEL 9's build has no FROM column
  unless `-f`), Debian/Ubuntu's patched 4.0.4 (logind's user sessions,
  processes in start order) or RHEL 10's 4.0.4 (logind's too, no FROM
  column unless `-f`; an ssh session has no terminal there, and its IDLE is
  the time since the last access to /dev, which clifrd records since
  2026-12-13: blank in older recordings, a header says so); JCPU, PCPU and WHAT from the processes alive
  at T with their CPU time at the last process sample. `last [-FRaiw] [-n
  N] [USER|TTY|reboot...]`: util-linux's last, which reads wtmp; clifr has
  no wtmp and writes its records from the utmp history (a login when a user
  record appears, the logout at its dead record or when clifrd saw it gone,
  none across a reboot), then runs util-linux's own pass over them
  (`crash`, `down`, `still logged in`, `gone - no logout`); `--at T` is
  `last -t T`, a range `-s A -t B`. Boots: the newest "still running", an
  earlier one ends at its last recorded sample; boot times are the
  kernel's (wtmp's record is written a few seconds later, when systemd
  starts). One difference on purpose: a boot whose last clifrd run did not
  stop cleanly ends in "crash" at its last sample on disk; util-linux runs
  such a boot on to the next shutdown record, since wtmp has no record of
  the crash. Older recordings: `last` lists the boots only, `who` and `w`
  say logins were not recorded. Checked against the real tools in
  containers (who 8.30/8.32, w 3.3.15/3.3.17, last 2.32/2.37, with crafted
  utmp and wtmp and real pty sessions), on Ubuntu 26.04 (uutils who 0.10.0,
  procps 4.0.4) and with ssh logins in the Rocky 8, Alma 9, Ubuntu 22.04
  and Debian 13 (who 9.7) VMs (identical but for the load averages, which are the sample's).
- `findmnt [-l]`: util-linux's tree (C locale: ASCII), TARGET SOURCE
  FSTYPE OPTIONS. The parent mount is not recorded: the tree uses the mount
  on the longest prefix of each path, which differs from findmnt only for a
  mount made under a path that was later mounted over.
- `sar [-A] [-u [ALL]] [-P ALL|CPUS] [-B] [-b] [-d [-p]] [-w] [-W] [-r [ALL]] [-S] [-H] [-v]
  [-q [KEYWORD]] [-I SUM|ALL] [-m CPU] [-n KEYWORD[,...]] [-F [MOUNT]] [-i SEC]` (`--since`/`--until`
  only): sar's reports as `sar -f` prints them from a day's file, in the recorded host's sysstat
  (C locale): 12.7.7, 12.6.1 (Ubuntu 24.04), 12.5.x (RHEL 9, Ubuntu 22.04), 11.7.3 (RHEL 8). The
  records are the system samples at each multiple of `-i SEC` (default 600 s, the clock's, as
  sa1's timer writes them); each report in turn with its `Average:`, `LINUX RESTART` at a reboot
  (its first record the next multiple, as after `sa1 --boot`), the header repeated as sar repeats
  it into a file. Reports: CPU (`-u`, `-u ALL`, `-P`), paging (`-B`), I/O (`-b`), block devices
  (`-d`, `-p`: whole devices, as sa1's default `-S DISK` collects them), task creation and context
  switches (`-w`), swapping (`-W`), memory (`-r`, `-r ALL`), swap space (`-S`), huge pages (`-H`),
  dentries/files/inodes/ptys (`-v`, from a read every minute), run queue, load and pressure (`-q`,
  `-q CPU|IO|MEM|PSI|ALL`), interrupts (`-I SUM`; sysstat 12.6 and later also `-I ALL`, per CPU
  with `-P`, from `/proc/interrupts` read every minute), CPU frequency (`-m CPU`), every `-n`
  report but FC (DEV, EDEV, NFS, NFSD, SOCK, IP, EIP, ICMP, EICMP, TCP, ETCP, UDP and their v6,
  SOFT), file systems (`-F`). `-B`, `-b`, `-d`, `-r ALL`, `-H` (sysstat 12), `-I` (12.6+), `-m CPU`,
  `-n SOFT` and `-q IO/MEM` use what clifrd records since schema 14 (2026-11-22). Not recorded:
  `-I ALL` of sysstat 11 and 12.5 (every IRQ number of `/proc/stat`), `-m FAN/TEMP/IN/BAT/USB`,
  `-y`, `-n FC`; `-A` prints the rest. The run-queue size reads one higher than sar's at times
  (clifrd's own threads run while it reads `/proc/loadavg`). It follows sysstat's code
  (packaging/notices/sysstat.txt).
  Checked (2026-11-22) against `sar -f` of the same minutes: sysstat's own collector
  (`sadc -S ALL 60`) beside a 5 s recording (`bench/sarcheck.sh`, `bench/sarcompare.sh`,
  `bench/sarcheck`) in Rocky 8 (11.7.3), Alma 9 (12.5.4), Ubuntu 22.04 (12.5.2) and 24.04
  (12.6.1): every report, row and item the same; of 14,600 values 88% exact, 10% within
  5%, the rest instantaneous values (dirty memory, run queue) and bursts at a record's
  boundary, as the records are seconds apart. Also against this desktop's own daily file
  (12.7.7, a day with reboots) and RHEL 8 and 9 VMs' (their boots and restarts in place).
  The schema 14 reports were checked the same way with `sadc -S XALL` (desktop 20 min, the four
  VMs 12 min): every report the same in each release (`-d` but for the partitions XDISK adds);
  per-minute values differ where records seconds apart split a burst, and the 20-minute
  averages agree within 1-5% (interrupts, `-b`, `-B`; CPU frequency is an instantaneous value).
  `clifr verify` compares the `sar REPORTS INTERVAL 1` clifrd runs in the background at each
  checkpoint (`--verify-every`; `-B -b -d -H -r ALL -n SOFT` included): every row matched on the
  desktop and in the four VMs.
- `pidstat [-u] [-r] [-d] [-w] [-h] [-l] [-p PIDS|ALL] [-C REGEX]
  [INTERVAL [COUNT]]`: sysstat 12's reports (without its first line, as
  mpstat). At T: since boot, over the uptime, as pidstat prints without an
  interval; over a range, between process samples. Only processes with
  activity unless named with `-p`; processes that started and ended
  between two samples are not in it. Recorded since 2026-10-22.
- `containers [-q] [--no-trunc]` (clifr only): the containers whose
  processes were seen, known by their cgroups (docker, podman, containerd,
  CRI-O; LXC, LXD and Incus by their name): id, name, runtime, start,
  processes and the earliest one; over a range first and last seen. Names
  since 2026-11-09: Docker's from its API's container list (read-only, on
  /var/run/docker.sock), rootful Podman's from its storage's list, Kubernetes
  pods' from the kubelet's /var/log/containers link names; never from a file
  that holds a container's environment. States and ports are not recorded; a
  container without processes is not seen.
- `systemd-cgls [-l] [-k]`: the process tree by control group, as
  systemd-cgls prints it without arguments (cgroups in cgroupfs order,
  delegated ones marked, command lines cut to `$COLUMNS` or 80 unless
  `-l`). A process's cgroup is read when it is first sampled and at every
  fd walk. As the recorded systemd prints it: 239 (RHEL 8) and 249
  (Ubuntu 22.04) "Control group /:", 252 (RHEL 9) also each cgroup's id
  and `user.*`/`trusted.*` attributes. Recorded since 2026-10-22. Under
  the shipped unit clifrd cannot read `trusted.*` attributes (that needs
  CAP_SYS_ADMIN); systemd writes `trusted.invocation_id` and
  `trusted.delegate` with the same values as their `user.*` copies, so clifr
  prints those from the copies (a header line says so); other `trusted.*`
  attributes (systemd-oomd's) are missing then.
- `top -b [-n 1] [-c] [-i] [-w COLUMNS] [-o FIELD] [-p PIDS] [-u USER]`:
  procps-ng 4's batch output. The summary comes from the system sample at or
  before T, the processes from the process sample at or before it, with
  %CPU over the interval since the sample before (top's own first screen
  covers a fraction of a second). The first line has T's clock, the uptime
  at T and the users as uptime counts them (since 2026-11-20). Recordings before 2026-10-22 have no SHR (`-`)
  and no priority (PR is 20 + NI, never `rt`). Over a range: one report per sample with `--samples`
  (`-n` and `-d` as top's).
- `ss -s`: the counts of /proc/net/sockstat and sockstat6 at the system
  sample at or before T (recorded since schema 3), estab (ESTABLISHED and
  CLOSE-WAIT) from /proc/net/snmp (since schema 4; before, counted from the
  TCP records at T).
- `nstat -a [-z]` at a moment: every protocol counter of /proc/net/snmp,
  netstat and snmp6 since boot, as recorded at the system sample at or
  before T (clifrd writes a counter when it changes, and all of them every
  5 minutes; since schema 4). Over a range, `nstat [-z]` shows each
  counter's increase from the start to the end and its rate per second.
- `netstat -s [-t] [-u] [-w] [-6]`: the same counters in net-tools 2.10's
  sentences, sections and quirks (counters its tables miss print as
  "Name: value", only when not 0). Checked with `clifr verify` here and in
  the RHEL 8, RHEL 9 and Ubuntu 22.04 VMs: every line, 100%.
- `netstat -i [-a]`: the interface table at the system sample at or before
  T, as net-tools prints it (Ubuntu 22.04's 2018 snapshot cuts names to 8
  columns, the others to 15): every interface of the host's network
  namespace that is up (`-a`: down ones too) in net-tools' name order (eth2
  before eth10), its MTU, packets, errors, drops and FIFO overruns, and
  flags; IPv4 address labels such as `eth0:1` as lines without
  statistics, as netstat lists them. From the same rtnetlink reads as `ip
  link` (schema 5). `-c` is refused. Checked
  against net-tools in the four VMs and on this desktop (2026-12-07): every
  line laid out the same, interfaces, order and flags the same; packet
  counts differ by what moved since the sample (up to `--sys-interval`).
- `netstat -ie [-a]`: the same interfaces in ifconfig's format, as net-tools'
  `ife_print_long` prints them: flags, MTU, the IPv4 address the name has
  (the first with that label: an alias such as `lo:1` has its own), its
  netmask and broadcast or point-to-point destination, the IPv6 addresses in
  `/proc/net/if_inet6`'s order, the hardware address by net-tools' type
  (ether, loop, tunnel, sit, ppp; `unspec` with 16 bytes for others: tun,
  gre, wireguard), txqueuelen, packets and bytes with their short form, and
  the `device` line (interrupt, memory range: `IFLA_MAP`). Ubuntu's net-tools
  prints bytes in SI units (KB, MB; a patch of its own, and a build without
  InfiniBand), RHEL's and Debian's in KiB and MiB: clifr follows the recorded
  distribution. The if_inet6 order and the device line are recorded since
  schema 18 (before: `ip address`'s order, no device line, a header says so).
  Checked against net-tools in the four VMs and on this desktop (2026-12-08,
  dummy, tun, ipip, sit, gre, veth and bridge interfaces, aliases, IPv6
  addresses of every scope, an e1000e's device line): every line the same
  but packet counts that moved since the sample. net-tools reads the
  hardware address into an uninitialized buffer, so for a device whose
  address is shorter than 8 bytes (gre: 4) ifconfig sometimes prints leftover
  bytes where clifr prints zeros (Alma 9).
- `ip [-s [-s]] [-d] link [show] [[dev] NAME]`: the network interfaces at the
  system sample at or before T, in iproute2's layout (flags, state, MTU,
  qdisc, addresses, RX/TX counters, `-s -s` error counters, `-d`'s generic
  attributes, altnames). clifrd reads them over rtnetlink at each system
  sample (schema 5). `-d` also prints the parameters of bridges, bonds,
  VLANs, VXLANs, macvlans, macvtaps and tun/tap devices, and of the ports of
  a bridge or bond, as the recorded distribution's iproute2 does; of other
  types (gre, sit, vrf, ...) only the name. Not reconstructed: those, XDP
  programs, VF information. Checked in six VMs (iproute2 5.15, 6.1, 6.2,
  6.15, 6.17, 7.0) against about 50 interfaces with different settings
  (`bench/iplinkcheck.sh`): every line the same but the bridge timers, which
  run on between the two.
- `ip [-o] [-d] [-4|-6] address [show] [[dev] NAME]`: the interfaces as above
  (without what only `ip link` shows) and their addresses at T, lifetimes
  counted down to T. clifrd follows address changes as the kernel announces
  them (rtnetlink notifications) and writes all addresses at its start,
  every hour and after lost notifications, so a change is placed at the
  moment it happened, not at the next sample. With `-6` the interface lines
  are the kernel's IPv6 view, as iproute2 prints them.
- `ip [-4|-6] [-d] route [show] [table ID|all]` and `ip [-4|-6] rule
  [list]`: the routes and policy rules at T, in the kernel's order, as
  iproute2 prints them (types, gateways, tables, protocols, scopes, metrics,
  flags, route metrics, multipath nexthops; expiring routes counted down).
  clifrd keeps each route's and rule's netlink message as the kernel sent
  it, records every change as it is announced, and dumps the tables again
  about a second after changes (at most every 10 s; not above 50,000 routes)
  so the order is right within seconds. Table names other than local, main
  and default print as numbers (a host's /etc/iproute2/rt_tables is not
  recorded); MPLS and other encapsulations are recorded but not printed.
- `ip [-s [-s]] [-4|-6] neigh [show] [dev NAME]`: the neighbour (ARP and
  NDISC) table dumped at the system sample at or before T (since schema 9),
  in the kernel's order; `-s` timers counted on to T (a neighbour used
  after the sample shows its older time). `ip netns [list]`: /run/netns at
  that sample with each namespace's id. Ubuntu 22.04's iproute2 5.15 layout
  for recordings of it.
- `dmesg [-T] [-t] [-x]`: the kernel log. `--at T`: the records of the boot
  running at T that were still in the kernel's buffer, as dmesg would have
  printed them; a range: the records written in it. clifrd reads
  `/dev/kmsg` as the kernel writes it (CAP_SYSLOG; the unit no longer sets
  `ProtectKernelLogs`) and applies the `--redact` patterns to it. `-T`
  computes times from the boot time as the host's util-linux does (2.32,
  2.37 and 2.41 each differently). The buffer's oldest record is noted at
  most 10 s after records arrive, so right after a burst the oldest lines
  may still be listed although the kernel had dropped them.
- `systemctl [list-units] [-a] [--failed] [--state=S] [-t TYPE] [--plain]
  [--no-legend] [PATTERN...]`: systemd's loaded units at T. clifrd lists
  them over systemd's private socket (as systemctl does as root; else the
  system bus) at the start, hourly, and a fraction of a second after
  systemd signals a change (at most every second), so a unit that failed
  and was restarted within that second may be missed. Printed as the
  recorded host's systemd prints them (239 on RHEL 8, 249/252 on Ubuntu
  22.04 and RHEL 9, 258 and later), with `*` and `->` instead of `●` and
  `→` when clifr's locale is not UTF-8, as systemctl decides it.
- `swapon [--show[=COLUMNS]] [--bytes] [--noheadings] [--raw]` and
  `swapon --summary`: /proc/swaps at the last system sample (since schema
  9), as util-linux prints it (`--show` prints nothing without swap areas;
  UUID and LABEL are not recorded). `lsmod`: /proc/modules likewise, as
  kmod prints it, each module's users in the order sysfs lists them.
- `lsblk [-f] [-b] [-n]`: the block devices of /sys/block as clifrd last
  read them (after the kernel or udev reported a change, else every
  minute; since schema 9), as util-linux prints the tree: sorted by device
  number, partitions and holders (LVM, dm-crypt) below their devices, file
  systems from udev's database, mount points from the mount table at T,
  FSAVAIL and FSUSE% from the last statfs sample. RHEL 8's 2.32 shows one
  MOUNTPOINT and `-f` without FSVER, FSAVAIL and FSUSE%. `mount -l` adds
  the labels.
- `lslocks [-b] [-n]`: /proc/locks at the last system sample (since schema
  9), in lslocks' order, with each locked file's path and size as clifrd
  found them through the holder's fds, and an OFD lock's holder (util-linux
  2.41; older ones print -1 "(undefined)"); commands from the process
  sample. `ipcs [-q] [-m] [-s] [-u]`: /proc/sysvipc likewise; owners named
  by the users of the machine running clifr.
- `sysctl -a | NAME... [-n] [-N] [-e] [-r REGEX]`: /proc/sys as clifrd last
  read it (every minute; since schema 9), walked and printed as procps'
  sysctl -a does; counters that change all the time are as of that read.
- `slabtop -o` and `numastat [-m] [-n] [-c] [-z]`: /proc/slabinfo and the
  NUMA nodes' numastat, meminfo and huge pages as clifrd last read them
  (every minute; since schema 9), as procps (3.3 or 4.0) and numactl
  print them. Values move within that minute.
- `conntrack -S|-C`, `nfsstat [-s] [-c] [-o ...] [-l] [-m]` and `mountstats
  [-n|-r|-x|-R] [MOUNTPOINT...]`: ctnetlink's per-CPU counters (only while
  nf_conntrack_netlink is loaded: clifrd does not load modules),
  /proc/net/rpc/nfs and nfsd, and the NFS mounts of /proc/self/mountstats,
  as clifrd last read them (every minute; since schema 9), in the recorded
  host's conntrack-tools and nfs-utils layouts.
- `ss` needs `-t` and/or `-u`; `-a` all, `-l` listening only, otherwise
  connected sockets only (as ss); `-p` owners, `-n` numeric ports (without
  it, names from `/etc/services` of the machine running clifr), `-4`/`-6`.
  The host's network namespace, as ss on the host; `-N CONTAINER|PID` a
  container's (id prefix or LXC name, as `clifr containers` lists them) or a
  process's namespace instead (recorded since 2026-11-08).
  Filters: `dst IP[/len][:port]`, `src ...`, `dport = :N`, `sport = :N`,
  joined with `and`. With events, connections, states and owners at a moment
  are exact (queues come from the last keyframe); a range summarizes TCP
  connections by process (count, peak, resets, retransmits, states), and
  `--list` lists every connection instead (see Range views).
- `netstat -n -t|-u [-a|-l] [-p] [-W] [-4|-6]`: the same data as `ss` in
  net-tools' layout (`-n` is required: past host names cannot be looked up).
  Program names come from the recorded argv[0], by net-tools' rule
  (recordings before schema 2 approximate it from the command line).
- `lsof [-p PIDS] [-u USERS] [-c NAME] [-i] [-a]`: selections ORed, or
  ANDed with `-a`, as lsof does (`-n`, `-P` accepted).
- `free [-b|-k|-m|-g|-h] [-w] [-t]` at a moment; over a range with
  `--samples` or `-s SECONDS` (`-c COUNT`), one report per sample.
- `events` (clifr only): a timeline of process starts and exits, OOM kills,
  mounts, recorder gaps, skipped samples and guard events (`--name REGEX`,
  `--type KINDS`); exits known only from samples are marked `~`.
- `mount [-l] [-t TYPES]`: the mount table as util-linux prints it (mount and
  file-system options, autoclear loop devices by their backing file,
  `/run/mount/utab` options), in mountinfo order; exact. `-l`: the labels
  (since schema 9). Over a range: the changes.
- `df [-h] [-T] [-i] [-a] [-l] [-x TYPE] [-t TYPE] [PATH...]`: usage from
  the sample at or before T, as GNU df selects and prints it (dummy, empty,
  devtmpfs and squashfs file systems left out, a device mounted twice listed
  once, df's rounding and column widths; `-a` all of them, the dummies with
  zeros; `-l` no network file systems). FUSE mounts without `allow_other` cannot be measured by
  root and are left out. Over a range with `--samples`.
- `life` (clifr only) lists start, end, duration, pid, ppid, command, exit
  code or signal, and a SENT BY column with the signal's sender when one is
  known: `PID (COMM, USER)`, `the kernel` (a fault, a timer or resource
  limit, the terminal's ^C, the OOM killer) or `itself` (`abort()`, `kill
  $$`). The sender is the last process to send that signal before the exit;
  a handler that re-raises its signal keeps the first sender. `events` shows
  it in its own SENT BY column beside the exit's STATUS (the sender's command
  line in `--json`'s `detail`);
  `--json` has `killer_pid` (0: the kernel), `killer_uid`, `killer_comm`,
  `killer_command`. `oom` the OOM kills with the largest processes; `mounts`
  the mount table at a moment or its changes over a range.
- `uptime`, `vmstat`, `mpstat`, `iostat`: at a moment the averages since
  boot, which is what the real tool prints without an interval (`uptime`
  at `--at T`: T's clock, the uptime at T, the users logged in then as
  procps counts them: utmp's user records with 3.3, logind's user sessions
  with 4; the load averages of the sample at or before T); over a
  range one report for the range, or one per interval with `--samples` or
  an interval argument (`"vmstat 60"`, `"iostat -x 60 10"`). `mpstat -P
  ALL` or `-P 0,3`; `iostat -x` (extended), `-d` (devices only), `-p`
  (partitions).
- Range views: a range has no single moment, so by default (`--summary`)
  clifr summarizes it in one report: ps and lsof one row per object with
  first/last seen and peaks; ss and netstat one row per process (its TCP
  connections, peak, retransmits, resets and the states they ended in); the
  counters one report. `--list` (ss, netstat) prints every TCP connection of
  the range instead, one row each in the command's own columns, with Opened
  and Closed (`-` if still open at the end) in place of the queues (known
  only at keyframes) and State its last state in the range; from events, so
  connections shorter than a sample are there too (TCP only; the command's
  `-a`/`-l` selection applies to that state). `--samples` prints the full output at every sample
  (spacing `-e`, at most `-n`). `--changes` (ps, ss, netstat, lsof, df,
  mount) prints, between consecutive samples, the rows that appeared,
  disappeared or changed (ps: command, user, parent or terminal; sockets:
  state or owners; df: Use% or the file system), as tables in the command's
  own format; anything shorter than a sample interval is in `events`.
- On a terminal, output goes through a pager (`-I`; `--plain` prints, as
  when piped): one page per sample or comparison; PgDn/n and PgUp/p move
  between samples, Home/End to the first and last, `g` jumps to a time
  (`HH:MM` without a date: the one nearest the sample shown, so on its day),
  arrows, space and `b` scroll, `q` quits. One page that fits on the
  screen is just printed.
- `clifr diff --at A --at B "COMMAND"` (ps, ss, netstat, lsof, df, mount)
  compares the two moments the same way: appeared, gone, changed.
- `--json` writes JSON Lines, one object per row. Each starts with the times
  it describes, in Unix milliseconds: `ts_ms` (the moment, or the row's own
  time), `sample_ts_ms` (the sample its sampled values come from),
  `from_ms`/`to_ms` (the range, or a counter interval). Each ends with
  `sampled`, the names of its fields whose values come from a periodic
  sample (fd walk, keyframe, per-process or counter sample); the others are
  exact (events) or fixed for the object's life. `info` and `verify` write
  one object; `top`, `htop`, `iotop` and `atop` one per screen (its processes
  inside), `sar` one per value line (`report`, `item`, `values` by sar's
  column titles); `tcpconnect -c` the connections it counts, not the counts.
  The user guide's "Using clifr from an AI agent" lists
  each command's form.

      {"ts_ms":1792380606000,"sample_ts_ms":1792380585319,"state":"ESTAB","recv_q":0,"send_q":0,
       "local":"192.168.1.12","lport":32800,"peer":"203.0.113.50","rport":443,"proto":"tcp",
       "inode":305975,"owners":[{"comm":"firefox","pid":12348,"fd":147}],"sampled":["recv_q","send_q"]}

- Query cost: clifr loads only the tables a query names, and the TCP tables
  and processes only around the time asked for. On a 6-hour recording of
  the busy load (978 MB, about 23 million connections; 2026-10-20,
  `longrec-20261020-0945`): `vmstat` 0.05 s and 93 MB, `ps aux` about
  0.1 s and 150 MB, `ss -tanp` 0.7–1.2 s and 0.5 GB, `lsof` 1.0–1.5 s and
  0.6 GB at any moment in it; `info` 0.4 s and 1.4 GB. A range costs in
  proportion to its length: 30 minutes of `ss -tan` (1.8 million
  connections) 5.2 s and 2.3 GB.
- `info` shows the recording range, samples and skips, rows per table, data
  size, recorder CPU and RSS, sample durations by phase, events and drops per
  source, guard-rail changes and the data kept per day recorded (finished hours
  only, time without samples left out).

### The present: `clifr --now`

`clifr --now "ss -tnp"` asks the clifrd of this host, over a local socket
(`/run/clifr/live.sock`, root and the `clifr` group), for a sample that is
written to disk at once, and shows it. For `lsof`, `ss` and `netstat` clifrd
also reads every open file or socket then. With `--since` it is a range that
ends now. clifrd takes at most one such sample every 10 s, and further apart
where one takes more than half a second; commands in between share it and say
its age. Measured on 2026-12-28 (22 CPUs): 0.05–0.16 s of CPU a request on a
desktop; at the busy load, a client asking in a loop cost clifrd 0.12 of a
core and no sample was skipped. On 2026-12-29, `ps aux` asked for every 11 s
for an hour on a desktop: 355 answers, all complete. Over 42 minutes of it
clifrd used 1.96% of one core, against 0.53% for one that nobody asked: about
0.15 s of CPU a request. While clifrd is shedding events (a flood of
processes) it takes no sample on request, and the command shows the last one.

### Events as they happen: `clifr events --follow`

`clifr events --follow` prints what clifrd records as it happens: process
starts and exits, OOM kills, mounts, systemd units and clifrd's own warnings;
TCP connections with `--type tcp`. It uses the same socket as `--now`.
`--since T` prints the past first and goes on without a gap or a repeated
event: clifrd writes a sample and marks in the stream what its files hold.

- While someone follows, clifrd applies events every 0.5 s instead of 5 s. A
  start waits up to 0.5 s more for its program's name (its exec).
- At most 8 readers. Each has a buffer of 4 MiB; one that reads too slowly
  gets a line saying how many events it missed. clifrd never waits for one.
- The events are the recorded ones: after redaction and the event budget.
- Checked on 2026-12-29 (22 CPUs): of about 8,000 events in 20 s, none missing
  and none extra against the recording, from now on and joined to the past at
  two moments, with two readers that never read and 389 that came and went;
  readers that kept up lost none in a flood of 20,000 processes. One reader cost
  clifrd 0.3 point of one core on a desktop (0.29% to 0.58%, one 48 s run).

### Bundles and sos report

`clifrd bundle` writes the recording, or what a window of it needs, as one
tar file to read on another machine; `clifr --data-dir FILE.tar` reads it
(unpacked into a temporary directory for the query):

    sudo clifrd bundle --last 6h -o /tmp/clifr.tar
    sudo clifrd bundle --since "2026-10-20 12:00" --until "2026-10-20 13:00" -o /tmp/clifr.tar
    clifr --data-dir /tmp/clifr.tar --at "2026-10-20 12:31" "ss -tanp"

- Data files are copied unchanged (the window's hours, whole), plus a
  lead-in for the state at the window's start (keyframe, samples), the
  values written only when they change, and `bundle.json` (the host's
  machine-id, boot id, time zone, versions, window, SHA-256 per file).
  Entity rows written after the window (processes and connections that
  closed later) are filtered to the ones that began by its end.
- Pure Go, safe while clifrd records. On the busy 6-hour recording: one
  hour in the middle 342 MB in 10 s (the filtering), the whole recording
  1.0 GB in 1 s; every output compared (44 moments, ranges, changes, diff)
  is identical to the same query on the recording.
- clifr refuses bundles of a newer layout, damaged files, paths outside
  the bundle and more data than the tar file itself holds (a sparse entry).
  `clifrd bundle -o FILE` also writes FILE.sha256 (`sha256sum -c`), and
  bundle.json now holds rows per file and table, the samples' span, interval
  and gaps, and the unclean stops, kernel crash records and full disks of the
  window; `clifr -D FILE verify --integrity` prints that and checks every file
  and page, reporting every damaged or missing file instead of the first.
  `clifrd bundle --split SIZE` cuts a bundle into parts (FILE.partN.tar,
  each a bundle with its own bundle.json and .sha256, a shared id, meta in
  part 1; a data file is never cut), which clifr reads together (`-D` once
  per part; missing parts are named). Queries on the parts of a 30-minute
  bundle cut into 8 MB parts gave the same `ps aux` as on the whole.
  `--salvage` reads a damaged or cut-short bundle without its bad files
  (named, with the times they cover); a recording directory is read without
  a file that is not a whole Parquet file (`pqstore.CheckFile`) or that
  DuckDB fails to read, with a warning, where one such file made every query
  of its table fail. DuckDB does not check Parquet's page CRCs: in a test of
  40 single changed bytes in one file, 14 failed the whole query and 2 gave
  wrong values silently. Every zstd page now carries its frame checksum, and
  the same test gave 35 files skipped with a warning, 5 with no effect on the
  query and no wrong values. clifrd logs every data file's SHA-256 as it
  writes it (`integrity/DAY.log`); `clifr verify --integrity` checks a
  recording or bundle against it (files without a logged sum are read page by
  page), without DuckDB: 1,842 files (61 MB) read whole in 1 s on the desktop.
- Sealing (`clifrd seal-setup`, off by default): after every flush clifrd seals the
  integrity log with an HMAC-SHA256 key that it then replaces by a one-way
  successor, so root gained later cannot alter, remove or reorder what was
  sealed before without `clifr verify --integrity --seal-key @KEYFILE` reporting
  it. The verification key is printed once and never stored on the host.
  Every file the store removes is logged and sealed too (compaction,
  retention with its period, size cap), a crash's unsealed lines are sealed
  "late" at the next start, a lost key file is noted and warned about, and
  bundles carry the logs so they verify anywhere. An hourly `seal anchor`
  journal line, where the journal is forwarded, shows a recording whose
  newest seals were cut off (`--seal-anchor`). Standard library only.
- A full disk once stopped clifrd (the flush error ended the recorder;
  systemd restarted it into the same error, losing the buffered minutes each
  time). A flush is now all or nothing (files staged, renamed into place
  when all are written: a partial failure used to write the tables that had
  succeeded twice on the retry), and on ENOSPC/EDQUOT clifrd deletes its
  oldest hours (never the newest two) and retries, else keeps recording
  into memory and retries every minute (guard events `disk_full`,
  `disk_ok`). Checked on a 3 MB tmpfs: no gap and no duplicate sample
  through a full disk. Any other failed write is handled the same way
  (guard events `write_failed`, `write_ok`): an `rm -rf` that deleted a file
  while clifrd was writing it (protection covers finished files only) used
  to stop clifrd. The memory guard does not bound the rows held meanwhile
  (a read-only file system grew clifrd by about 2 MiB a minute at a 5 s
  interval): they may grow about 64 MiB (32 MiB of row data) beyond what
  was held at the first failure, then they are dropped (a gap, named by a
  `write_failed` guard event; ended processes and connections are kept) and
  what clifrd writes only when it changed is written whole again. Rows
  still unwritten when clifrd stops make it exit with an error.
  A bundle from another machine needs no root to read: open it as an
  ordinary user, not with sudo (its Parquet files are parsed by DuckDB).
- `deploy/sos/clifr.py` is a plugin for `sos report` (install it beside
  sos's plugins, `sos/report/plugins/`). It adds the bundle as
  `sos_commands/clifr/clifr-bundle.tar`, plus `clifrd --version`,
  `clifrd doctor` and `/etc/clifr`:

      sos report -o clifr                       # the last 6 hours
      sos report -o clifr -k clifr.window=24h   # or all
      sos report -o clifr -k clifr.start="2026-10-20 12:00" -k clifr.end="2026-10-20 13:00"

  Tested with sos 4.11.2 (Ubuntu's package, run from its files). xz
  hardly shrinks the Parquet files: plan the upload size (about 175 MB
  per hour at the busy load).

## Tests

    go test ./...                                                  # unit tests, /proc fixtures
    sudo env PATH=$PATH HOME=$HOME go test -tags e2e -count=1 ./test/e2e      # about 3 minutes: an incident, and a recorder restart
    sudo env PATH=$PATH HOME=$HOME go test -tags truth -count=1 -timeout 40m -v ./test/truth -scale small|full

The **ground-truth test** (`test/truth`; small about 4 minutes, full about 14)
runs the recorder with its defaults while a helper does things whose exact
outcome the test knows: 10,000 TCP connections of 50–200 ms, 5,000 processes
of under 100 ms with known arguments and exit codes, 500 connections aborted
by the server and 500 refused, an OOM kill in a cgroup, a tmpfs mounted,
remounted and unmounted, and a deleted file held open for 10 minutes. It then
asks the CLI and counts found against expected per check. Results go to
`bench/results/truth-<scale>-<time>/truth.md`.

## Benchmark

Everything runs unattended as root and writes CSV files plus machine
information under `bench/results/<name>/`. The scripts stop below 1.5 GB of
free disk and validate every run. Keep the machine otherwise idle.

1. **Setup** (once): installs PostgreSQL with pgbench and atop, and builds
   the tools into `bench/bin/`.
   `clifr verify` of the system-wide tools also needs the sysstat package.

       sudo bench/setup.sh

2. **Cost and impact matrix**: configurations A (workload only), B (clifr
   30s/120s, the default), C (10s/60s), D (60s/300s) and R1 (atop at 30 s),
   each 3 times in interleaved order, 2 minutes of warm-up and 15 minutes
   measured. About 4.5 hours.

       sudo bench/run.sh --profiles busy --rate 80000 --cpus 0-11

   The pgbench rate must be calibrated per machine: about a third of the
   read-only throughput measured with the busy load running. `--cpus` pins
   PostgreSQL and pgbench (here to the performance cores of a hybrid CPU).
   `bench/run.sh --smoke` is a 3-minute check of the harness.
   `--configs N1` runs Prometheus Node Exporter instead, for comparison
   (package `prometheus-node-exporter`; scraped every 15 s from outside its
   cgroup). `--configs U` runs B under the unit's CPU and memory limits
   (read from `deploy/clifrd.service`), `U2` under those of `--unit2 FILE`.

3. **Scaling** (about 2 hours): no workload; processes, open fds, TCP
   connections, process spawns and connection churn varied one at a time,
   with the CPU guard rail off and the eBPF programs' run time measured.

       sudo bench/scaling.sh

4. **Report**: one self-contained HTML page and a Markdown summary.

       mkdir -p bench/results/report
       go run ./bench/report -out bench/results/report bench/results/<matrix> bench/results/<scaling>

5. **Accuracy against the real tools** (20 minutes): record under load with
   checkpoints, then `clifr verify`. `bench/accuracy.sh --profile busy`.
6. **Real server** (optional): `bench/passive.sh start|status|stop` records
   for 24 h with no generated load, with the `[Service]` settings of
   `deploy/clifrd.service` (limits, capabilities, sandbox; read from the unit
   at start, `CAP_SYS_ADMIN` added before Linux 5.8). `start` prints the event
   sources the recorder got (eBPF or the fallbacks).

How it measures:

- **Load generator** (`bench/load`), profile `busy`: 2,000 long-lived
  processes holding 50,000 files, 20,000 concurrent TCP connections, 500 new
  connections and 50 new processes per second.
- **Workload**: pgbench, read-only at a fixed rate with the database in
  memory. The recorder's impact shows as added latency or as a shortfall
  from the target rate.
- **Isolation**: load, recorder (or atop), pgbench and PostgreSQL each run in
  their own cgroup; a sampler records their CPU, memory, IO and pressure
  every 5 s. The recorder runs with nice 10 and the idle IO class like the
  shipped unit, but without its CPU and memory caps, so the true cost is
  measured. The 2% guard rail is on in the matrix and off in the scaling runs.
- **Statistics**: means over repeats with 95% confidence intervals
  (t-distribution); differences against the baseline with Welch's interval.

## Results

Machine: Intel Core Ultra 7 155H (22 logical CPUs, bare metal), 61 GB RAM,
NVMe, Ubuntu 26.04, kernel 7.0, PostgreSQL 18. The numbers are from one
machine and one synthetic load; the full reports are generated under
`bench/results/` (not committed).

### Accuracy

Ground truth at full scale (2026-10-10, `truth-full-20261010-1602`): **0 of
41 checks differ.**

| Scenario | Result |
|---|---|
| 10,000 TCP connections of 50–200 ms | both ends found with owner, peer and direction; durations within 20 ms (p99 error 1 ms); no connection recorded that did not exist |
| 5,000 processes of under 100 ms | all found with pid, full command line and exit code; durations within 20 ms (p99 error 10 ms); none recorded twice |
| 500 server aborts, 500 refused connects | every reset attributed to the right end |
| OOM kill | recorded with time, command and RSS at the kill |
| Mount, remount, unmount | 5 of 5 changes in order, within 1 ms |
| Deleted file held 10 minutes | listed at three moments, gone after release; first seen 110 s after it was deleted (open files are sampled) |
| Event stream | 0 of 186,988 events dropped; keyframe checks found no connection missed or kept too long |

System-wide tools (2026-10-12, a 25 s recording with 4 checkpoints on the
idle machine): `uptime`, `vmstat`, `mpstat -P ALL` (92 rows) and `iostat -dx`
(232 rows) all matched the real tools' output within 1% or 0.02.

`free`, `ps -ef` and `netstat -tanp` (2026-10-19, a 150 s recording with 5
checkpoints on the test machine with a desktop session): `free` 10 of 10
rows within 2%, `ps -ef` 2,644 of 2,644 rows exact, `netstat -tanp` all 218
rows matched; 84 differed in PID/Program, all of Chrome processes, which
rewrite their whole command line, and 3 in State, as `ss` shows. Since
schema 2 the recording keeps where argv[0] ends: in a 70 s recording with 3
checkpoints `netstat -tanp` matched 154 of 154 rows, 99.35% exact (one
sampled Send-Q).

`top -b -n 1 -w 512` (2026-10-21, a 2-minute recording with 4 checkpoints
on the test machine): 2,102 of 2,102 process rows matched, 83.7% exact in
USER, PR, NI, VIRT, RES, S, TIME+ and COMMAND. PR differed in 304 rows, all
real-time or other non-default scheduling (`rt`, -51, -2: not recorded);
RES and TIME+ in about 25 each (top ran about 350 ms after the sample);
the task counts and memory lines matched. In a second such recording
`pstree -lpT` placed 836 of 836 processes under the right parent in the
right order, and `ps auxfwww` drew the same tree prefix for 2,094 of 2,094.
In a third (4 checkpoints), `findmnt` matched 376 of 376 lines exactly and
`df -al -x autofs` 372 of 372 rows; `pstree -lpT` had the right parent and
name for 863 of 866 processes (the 3: a Firefox process that renamed itself
after the sample; names are recorded at start and exec).

`nethogs` (2026-12-22, `bench/nethogscheck.sh`: a stream of 2.4 GB over 200 s,
small echoes and a short connection every 2 s to another VM, `clifr verify` every
30 s): on the desktop and in six VMs (Rocky 8, Alma 9 and 10, Ubuntu 22.04 and
24.04, Debian 13) every process line of nethogs's own trace output matched clifr's
within 10% (28 to 34 lines per host), and every screen captured in tmux (6 per
host) was laid out the same. Before (step 1, a VM's ssh transfers measured with
`nethogs -t -v 2`), received bytes matched within 0.05-0.8% and an upload through
TSO counted 4.5% high; nethogs put a script's 50 short connections in `unknown
TCP`, clifr on the script.

Against the real tools at the busy load (2026-10-13,
`accuracy-busy-20261013-2044`): 20 minutes, the real commands captured at 10
checkpoints and compared with the reconstruction for the same moment.

| Tool | Rows in the real output | Matched | Only on one side, started or ended while the real command ran (missing / extra) | Only on one side, not explained (missing / extra) |
|---|---|---|---|---|
| `ps aux` | 25,158 | 99.92% | 20 / 26 | 0 / 0 |
| `ss -tanp` | 697,048 | 99.54% | 3,180 / 2,352 | 2 / 2 |
| `lsof -n -P` | 1,099,499 | 100.00% | 0 / 525 | 1 / 52 |

- The real `ss` finished about 1.3 s after the sample and the real `lsof`
  about 2.3 s after it, with 500 connections opening and closing per second.
  A row counts as explained when the recording shows the process, socket or
  fd starting or ending in that gap.
- `ss`, not explained: TIME-WAIT sockets that the real `ss` prints with a
  device suffix (`addr%wlp...`), which clifr does not have for them.
- `lsof`, not explained by that rule, traced one by one on 2026-12-14: of the
  52 extra rows, 24 are files closed and reopened between the two reads of
  their process (`gnome-shell`'s graphics buffers, pidfds of the load
  generator), 12 are UDP sockets a browser had closed since the last keyframe,
  10 are files of the same kind at another fd number (timer fds, pidfds) and 6
  are other files opened or closed around the check. The UDP rows match the
  recorded keyframes; the other causes are inferred from fd counts and file
  types. The missing row is a timer fd that moved to another number, its old
  number being one of the 10.
- Fields of matched rows that did not change in the gap: `ps` 99.40% exact
  (RSS, state and CPU time move between the sample and the command), `ss`
  99.99%, `lsof` 99.94%.
- System-wide tools at the same checkpoints: `vmstat` 10 of 10, `mpstat`
  230 of 230 and `iostat` 570 of 570 rows within tolerance; `uptime` 9 of 10
  (one load average off by more than 0.05).
- The recorder dropped no event. With the captures it used 387 MiB on
  average (510 MiB at most), against 327 MiB without them.

An earlier run the same day (`accuracy-busy-20261013-1833`) had 21 / 21
unexplained `ss` rows and 17 / 65 `lsof` rows. It led to three fixes: the
IPV6_V6ONLY flag is recorded (dual-stack listeners), `clifr verify` checks
the held-fd table for files that changed in the gap, and the real `lsof` is
captured without per-thread rows (1.2 million lines and 12 s per checkpoint
before, which also took the recorder to 947 MiB).

### Cost at the busy load

Three runs of 15 minutes each of the default configuration against no
recorder (2026-12-04, `busy-20261204-0b`, clifrd of commit `b5be524`, browsers closed).
The 2026-11-22 batch (`report-20261122-2240`, commit `0daec32`) is in brackets,
and atop's figures are from it.

| Metric | clifr, default (B) | atop 30 s |
|---|---:|---:|
| CPU, % of one core | 2.20 ± 0.04 (2.17) | 0.54 ± 0.02 |
| CPU, % of one core, averaged over an hour with compaction | about 3.2 | |
| CPU, % of the machine | 0.10 (0.10) | 0.02 |
| Memory (anonymous), average | 292 MiB (288) | 25 MiB |
| Memory (anonymous), max | 336 MiB (333) | 31 MiB |
| Data kept per day | about 3.3 GiB, compacted (4.08 uncompacted) | 0.31 GiB |
| Written to disk per day | about 15 GiB with compaction (11.6 without) | 0.74 GiB |

**Compaction.** A 15-minute run never reaches the end of an hour, so these
runs leave out the hourly compaction, which merges an hour's 5-minute files
into one per table. Until commit `86a8a1c` the busy load never compacted at
all: compaction waited while the heap was above half the memory guard, and at
this load it always was. A 75-minute run with the fix
(`busy-20261205-compact`) compacted the hour right after it ended: 19.4 s of
CPU for 31.5 minutes of data, so about 37–39 s for a full hour, a burst at
the start of each hour that adds about 1 point to the hourly average (2.99%
over that run, 2.27% for the same run without compaction on 12-04). Memory
did not change (no data shed). The compacted hour is 19% smaller (2.39
against 2.95 MB a minute) and 26 files instead of about 700. The unit's
`CPUWeight=10` gives the workload priority during that burst.

On 2026-11-22 the aggressive configuration (10 s / 60 s) used 2.88%, the
conservative one (60 s / 300 s) 1.89% (not rerun since). The guard rail kept the fd
interval at 2 minutes in each default run. The 0.14 point from 2026-11-19 to 11-22
is what iotop, atop and htop need, read at every sample: each process's
main-thread run time (the I/O rule), the per-thread walk of multi-threaded
processes and the I/O priority. The process phase of a sample takes 76
against 53 ms (median); memory, disk and the other phases are unchanged.
The 10 s configuration samples three times as often and rose most (+0.29).
On 2026-11-19 the default configuration cost about 0.1 point more than on
2026-10-23 (1.90%): what came between (network namespaces, container names, the event
budget, the integrity log, pstore, mounts and users read on another machine)
adds small amounts that a profile cannot separate from noise. The TCP event
budget's filter was made cheaper before this batch (one decision per batch
of events: 2.11% against 2.09% in two runs each, `cpu-ab-20261119`).
Browsers open on the benchmark machine added 0.3–0.4 point (clifrd records
the whole machine), so the batches are run with them closed.

**Per-process TCP traffic** (`--tcp-traffic`, for `nethogs`; 2026-12-22,
`traffic-ab-20261222b`): three pairs of default runs alternating with and without
it, browsers closed: 2.31% against 2.24% of one core (+0.07 point), anonymous
memory 305–315 against 302–305 MiB on average and 346–359 against 331–341 MiB at
most; disk and rows written unchanged. Reading the counters of the load's 40,000
connections takes 30–45 ms, so clifrd read them at 10 of 35 samples (keyframes
included, which reuse their own dump). Read at every sample, the first version
cost +0.2 point and about 15 MiB (`traffic-ab-20261222`). In each batch one run
with the traffic crossed the hour and compacted (3.06% and 3.16%, not counted).

In 2026-10-23's batch, step 4 added
about 0.05 points: its reads at every system sample take about 0.3 ms
together, those once a minute about 15 ms (block devices 6.6, sysctl 5.4,
slabinfo 3 ms), which lengthens every other 30 s sample by that much (the
samples without an fd walk 71 against 57.5 ms median; with one 300 against
283 ms). Step 3's per-process reads made the samples with an fd walk about
45 ms longer (283 against 238 ms), the others about 2 ms.
Memory is about a third lower than in the 2026-10-17 batch: rows held in
memory are pointer-free and the heap target is 256M (see Limitations). What
phase 3 added (three times as many system-counter samples, `/proc/<pid>/io`
reads, statfs per mount) did not change the CPU measurably: a single run on
2026-10-17 without it also used 1.84%.

Impact on pgbench at 80,000 transactions per second, default configuration
against no recorder:

| Metric | No recorder | Difference | 95% interval |
|---|---:|---:|---|
| Transactions per second | 80,001 | +0 | −31 to +32, within noise |
| Latency average | 0.071 ms | +0.001 ms | −0.001 to +0.002, within noise |
| Latency p99 | 0.119 ms | +0.002 ms | −0.001 to +0.006, within noise (2.0%) |
| Latency p99.9 | 0.167 ms | +0.029 ms | −0.007 to +0.065, within noise |

The clifr configurations added up to about 1 µs to the average latency
(within noise) and 1–3 µs to p99 (1–2%; within noise on 2026-12-04, measurable
for the default and the 10 s configurations on 2026-11-22; within noise on 2026-11-19, +3 µs on
2026-10-22, +2 µs for all three on 2026-10-21); atop added nothing
measurable. The machine's CPU use rose by 0.4–0.5 points (0.2–0.4 on 2026-11-19), about
9–11% of one core, more than the recorder's own 2.2%. The eBPF programs run
in the observed processes' own kernel paths, so their time is charged to those
processes, not to the recorder. These runs did not measure it, but one run of
the default configuration at the same load with `--bpf-stats` (2026-11-20,
`killers-20261120`) did: 0.85% of one core in the programs (kernel.bpf_stats_enabled;
most of it the TCP state-change program, 5,000 runs/s at 0.9 µs each), beside
the recorder's 2.14%. That count leaves out the trampolines' entry and exit and
cache effects on the traced paths, so it is a floor; the rest of the
difference, about 6–8% of one core, is not accounted for (0.4–0.5 points over
22 CPUs is close to the noise). The 2026-10-19 and 2026-10-17 batches showed no measurable change,
but their no-recorder runs varied far more (average latency ±0.008 ms
against ±0.000 ms now), so a 1 µs effect was within their noise; clifr's
latency itself is lower than on 2026-10-19 (0.071 against 0.075 ms). In the
2026-10-12 batch the default configuration raised the average by 0.002 ms
and p99.9 by 0.121 ms, both measurable.

### Disk: process samples sorted

Since commit `c322a9a` (after 0.3.0) clifrd writes the per-process samples
(`proc_samples`, the largest table on a quiet machine) sorted by process and
time, at every flush and compaction; the schema is unchanged, and readers
take older files as they are. Measured on the desktop over 24 hours with the
packaged service (2026-11-30 to 12-01, `bench/results/verify-20261201`):

| | 0.3.0 | sorted |
|---|---:|---:|
| `proc_samples`, bytes a row (00–06 UTC, a day apart) | 29.6 | 15.7 (−47%) |
| `proc_samples`, share of the data kept | 41% | 27% |
| Whole recording, a day | 28.0 MiB | 20.3 MiB |
| Compaction and retention CPU, an hour | 2.21 s | 2.17 s |
| clifrd overall (browsers open) | | 0.45% of one core; systemd's memory peak 253 MiB, page cache included |

The day with the sorted files was also a quieter one (fewer rows at
night), so part of the whole-recording difference is the load; per row,
the process samples are about half the size, and compaction costs the same.
`clifr verify` over that recording matched as before, once start times
after a clock step were fixed (`866a0cc`: NTP's step at boot moved the
later runs' process starts by a second). At the busy load the process samples are a small part of the recording
(TCP connections and transitions are most of it): the data kept there fell
from 4.08 to about 3.3 GiB a day because the hours are now compacted (see
[Cost at the busy load](#cost-at-the-busy-load)), not because of the sorting.

### Scaling

One dimension varied at a time, no workload, guard rail off, 7 minutes per
point. The budget is 2% of one core.

2026-11-22 (`scaling-20261122-2240`); the 2026-11-09 batch
(`scaling-20261109-0857`) is in brackets.

| Point | Recorder CPU | eBPF programs | Memory max |
|---|---:|---:|---:|
| Baseline (2,000 processes, 50,000 fds, 20,000 connections, 50 spawns/s) | 0.68–0.73% (0.66–0.68%) | 0.04% | 208–235 MiB (189–229) |
| 10,000 processes | 1.29% (1.20%) | 0.04% | 271 MiB (250) |
| 200,000 open files | 0.98% (0.97%) | 0.04% | 284 MiB (273) |
| 100,000 connections | 1.14% (1.09%) | 0.07% | 370 MiB (397) |
| 10 spawns/s | 0.65% (0.62%) | 0.04% | 266 MiB (237) |
| 200 spawns/s | 0.78% (0.80%) | 0.14% | 237 MiB (228) |
| 100 new connections/s | 1.23% (1.19%) | 0.23% | 255 MiB (255) |
| 500 new connections/s | 1.83% (1.81%) | 0.95% | 315 MiB (312) |

All 15 points fit the 2% budget, as in every batch since 2026-10-17 (1 of
15 on 2026-10-12). CPU is up to 0.09 points higher than on 2026-11-09, most
with 10,000 processes (the per-process reads for iotop, atop and htop); the
samples without an fd walk are 4–25 ms longer (median); memory is the same
within noise, and peak memory 20–35% lower than on 2026-10-17.
The eBPF programs run inside the observed processes' own kernel paths, so
their time is charged to those processes and is not part of the recorder's
CPU figure.

### Compared with Prometheus Node Exporter

At the busy load: clifr from the matrix above (batch 1620, three runs) and
the 2026-10-17 batch (1133); Node Exporter 1.10.2 with the Debian package's default collectors,
scraped every 15 s (one run, `nodeexp-busy-20261016-1405`). Prometheus
itself was not run: its column is an estimate.

| | clifr, batch 1620 | clifr, batch 1133 | Node Exporter | Prometheus server (estimate) |
|---|---:|---:|---:|---:|
| CPU, % of one core | 1.84 | 2.14 | 1.36 | well under 1 |
| Memory (anonymous), average / max | 285 / 332 MiB | 429 / 488 MiB | 9.0 / 9.7 MiB | about 50–150 MiB |
| Data kept on the host | about 178 MB/h | about 178 MB/h | none | about 1–1.5 MB/h |
| Data kept at the default retention | about 2 GB (the 2G size cap; 72 h would be 13 GB) | about 13 GB (72 h) | none | about 0.35–0.5 GB (15 days) |
| Written to disk | about 538 MB/h | about 565 MB/h | none | about 5–10 MB/h |
| Network | none | none | 274 KB per scrape (about 66 MB/h uncompressed) | receives the scrapes |

Node Exporter's CPU comes mostly from slow collectors on the laptop-class benchmark
machine (`systemd`, `hwmon`, `powersupplyclass`, `thermal_zone`: about
200 ms per scrape); on a server it would likely be well under 1%. Its data
is kept by a Prometheus server, usually on another machine: about 3,100
series, so about 18 million samples per day at 15 s, at the 1–2 bytes per
sample Prometheus documents; its disk writes (write-ahead log, head chunks,
compaction) are a few times that. Its memory is a few KB per series plus
the server's own base.

The two do different jobs. Node Exporter reports system counters at each
scrape and keeps nothing between scrapes. clifr records every process,
connection and open file so that `ps`, `ss` and `lsof` can be answered for
any past moment. At this load that is about 1,000 connection ends and
5,000 TCP state changes per second, 50 process starts per second, and in
memory 2,554 processes, 7,306 sockets, 57,000 open fds and about 30,000
connections in time-wait. For the part both do, the system counters, clifr
keeps about 0.3 MB per day and spends about 0.2 ms per sample.

Estimated floor for clifr at this load, if every reduction we know of were
made (not measured):

| | Now | Best case in Go | Best case in Rust | Node Exporter |
|---|---:|---:|---:|---:|
| Memory (anonymous) | 285 MiB | about 60–100 MiB | about 30–50 MiB | 9 MiB |
| Data kept | 178 MB/h | about 55–90 MB/h | the same | none (Prometheus: about 1–1.5 MB/h) |
| Written to disk | 538 MB/h | close to the data kept | the same | none (Prometheus: about 5–10 MB/h) |

The tracked state alone is some 20–30 MB in compact form, and each
connection needs some 15–25 bytes on disk even with a tight encoding
(about 48 now, transitions included). Only recording less closes the gap:
at this load all connections are loopback from the load generator, and
without them clifr is near its idle figures (about 22 MB/h and 171 MiB in batch 1133).
The fair comparison for clifr is atop with process accounting or a
continuous eBPF tracer, not a metrics exporter.

## Limitations

- **The latest minutes are not on disk** until the next flush; `clifr --now`
  has them written at once (see "Querying"). Otherwise clifrd keeps rows in memory
  and writes them every `--flush-interval` (5 minutes), so a moment after
  the last flush is refused ("after the end of the recording ... clifrd
  writes to disk every 5m0s"), like a moment in a gap of the recording.
  A shorter interval (`intervals.flush: 1m` in clifrd.yml) narrows that
  window and what a crash can lose, at a small cost. Measured on 2026-11-18
  (two 15-minute runs of each setting, `bench/run.sh` config B):
  - **Busy load:** no difference. `--flush-rows` already writes every 1–2
    minutes there.
  - **Light load:**
    - CPU: 1.05% against 0.98% of one core; p95 over 5 s 2.5% against 2.0%.
    - Disk writes: 1.25 GiB a day against 0.89 (+40%).
    - Data files in the current hour: 2.6 times as many (27% more bytes),
      until the hourly compaction merges them.
    - Memory peak: about 15 MiB lower.
    - pgbench latency: unchanged.

  The compaction of those extra files was not measured (the runs were
  shorter than an hour).
- **OOM victim's RSS on RHEL 8 and 9** comes from the SIGKILL the OOM
  killer sends just before (their `oom:mark_victim` tracepoint has no RSS
  fields): within 0.5% of the kernel's "Killed process" line in the VM
  runs; with the classic fallback programs (no `tp_btf`) it is unknown (0).
- **RHEL 8 misses about one time-wait start in 1000 connections** in some
  ground-truth runs: its TCP hooks are kprobes, which the kernel skips while
  another BPF program runs on that CPU. The recorder infers it: a close from
  FIN_WAIT2 or CLOSING without a reset means the kernel made a time-wait
  socket (`recorder_stats` source `tcp_time_wait_inferred`; state
  TIME_WAIT, corrected by the next keyframe). If a reset in FIN_WAIT2 was
  missed too, `ss` shows a time-wait socket that did not exist for up to
  60 s.

- **CPU is slightly above the 2% budget at the busy load**: 2.20% of one core
  on average (2026-12-04; 2.17% on 11-22, 2.03% on 11-19, before the per-process reads for
  iotop, atop and htop; 1.84–1.94% in the batches of 2026-10-19 to 11-09); the hourly
  compaction adds a burst of 30–40 s of one core, about 3.2% averaged over the hour. Every scaling point is within
  it. The guard rail lengthens the fd interval only when the fd walks are
  at least a quarter of the recorder's CPU (9–14% at the busy load), so it
  kept the interval at 2 minutes in every default run.
- **Memory**: 292 MiB on average (336 at most, 2026-12-04) at the
  busy load and up to 370 MiB with 100,000 connections (2026-11-22), down
  from 429 / 488 and 561 MiB: rows held in memory are pointer-free
  (fixed-size addresses, enums and interned names instead of strings and
  pointers), so the garbage collector does not scan them, and the heap
  target is 256M. Rows are buffered until
  the 5-minute flush. The shipped unit allows 768 MiB; above that the
  recorder is killed and restarted, losing the rows since the last flush.
  Since 2026-10-14 the recorder trades some memory for CPU: garbage is
  collected at Go's default rate while the heap is small
  (`--gc-heap-target`). In single runs this cost about 85–90 MiB more
  anonymous memory and saved about 0.5% of one core at the busy
  load. With the pointer-free rows the default target was lowered from
  384M to 256M (2026-10-18): in single runs about 45 MiB less at the busy
  load and 86 MiB less with 100,000 connections (348 MiB max), for under
  0.1% of one core; below 256 MiB of heap it makes no difference. A fixed Go memory limit (`GOMEMLIMIT`) is not a safe alternative:
  at 384 MiB it took the recorder to 11% of one core with 100,000
  connections, mostly collecting.
- **The unit's CPU limit is a low weight** (CPUWeight=10, CPUQuota=50%):
  on a machine whose CPUs are all busy the recorder gets a small share and
  may fall behind (its eBPF buffers then drop events, counted per source).
  The benchmark measured the weight only against the load generator and
  pgbench (PostgreSQL runs in another slice); a tight quota is worse:
  CPUQuota=5% dropped events at the busy load (see [As a service](#as-a-service)).
- **Open files are sampled.** A file opened and closed between two walks is
  never seen, and one is stored only at its second walk. Memory-mapped files,
  DEVICE and SIZE/OFF and per-thread rows are not recorded.
- **eBPF losses without a drop count**: the kernel does not run a tracing
  program on a CPU where one is already running. Paired programs and the
  keyframe check cover TCP state changes, exec and exit; a few missed runs
  were counted (up to 5 per run), none of which lost a connection in the
  checks.
- **Events can be lost on purpose.** Any user who forks, execs or connects
  faster than the recorder drains its buffers (4 MiB for process events, 8
  for TCP) makes it drop events, and a process too short-lived for any
  sample is then missing. Drops are counted per source and sample: a range
  query (`events`, `life`, `oom`, `ss --since`) whose window holds some says
  so in a `# events lost in this window` line. The eBPF maps that track
  socket owners and counters (131,072 sockets) and connects and accepts in
  progress (16,384 threads) evict their oldest entries when full; a user
  holding more makes other connections lose their owner until the next fd
  walk, or their reset and retransmit counts, without a count.
- **System-wide tools**: resolution is the sample interval, so `mpstat 1`
  cannot be reproduced. `uptime` has no user count before 2026-11-20 (logins
  not recorded). `vmstat`'s `r` and `b`
  are the values at the sample. On its since-boot line procps-ng 4.0.4
  prints a context-switch figure that is not per second; clifr prints the
  per-second rate. Interval output is not compared by `clifr verify`.
- **`nethogs` is TCP only**, in the host's network namespace: UDP (nethogs
  `-C`), forwarded traffic and containers in their own namespaces are not
  recorded. Packet sizes are estimated from the segment counts (bulk sends
  through TSO a few percent high), rates are over the sample interval (nethogs:
  the last 5 s), and a connection counts on the device it is routed through,
  once (nethogs counts every device it captures). Recorded since schema 21.
- **Dual-stack listeners in `ss`**: recordings made with a recorder older than
  2026-10-13 do not have the IPV6_V6ONLY flag, so a listener the real `ss` prints as `*:port`
  appears there as `[::]:port`. A listener's backlog (Send-Q) is 0 until
  the next keyframe, like the other queue values.
- **UDP sockets** are read at keyframes only (every 5 minutes by default):
  one opened since the last keyframe, such as a browser's QUIC connection,
  shows in `lsof` as a `sock` file with no name, and not in `ss` or
  `netstat`, until the next keyframe reads it. One closed since then still
  shows in `lsof`, `ss` and `netstat` until the next keyframe.
- **Open files in `lsof`**: recordings made before 2026-12-01 show packet
  and raw sockets as `sock` with no name, dma-buf files as `unknown` (lsof: `0000`)
  and namespace files by their link target (`mnt:[4026533094]`; lsof: `mnt`).
- **An fd that moves to another number**: a process whose fd count did not
  change is not read again until every fifth walk (`--fd-full-every`, 10
  minutes by default), so a file it closed and opened again under another
  number (a desktop's timer fds, a supervisor's pidfds) shows at its old
  number until then. `clifr verify` counts these as extra `lsof` rows: at most
  10 of 1.1 million at the busy load (2026-10-13). `--fd-full-every 1` reads
  every process at every walk (about three times the walk's time on the
  desktop).
- **Namespaces**: TCP and UDP sockets of every network namespace since
  2026-11-08 (containers, pods; `ss -N`), the host's only before. In other
  namespaces queues come from `/proc/PID/net` at keyframes (sock_diag would
  need `setns`, i.e. CAP_SYS_ADMIN): a listener's Send-Q (backlog) is 0 and
  an IPv6-only listener shows as `[::]`, not `*`. Only the host's mount
  namespace (init's: under the shipped unit clifrd's own is a sandboxed
  copy) is recorded. Under the unit, `clifr verify`'s captures
  of mount, df, findmnt and lsblk run in that sandbox, so their comparisons
  are only meaningful when clifrd runs outside it. A user's FUSE mount
  without allow_other refuses statfs to root, so `df` leaves it out (as a
  root df does).
- **Zombie processes** disappear from `clifr ps` at their exit event, while
  `ps` lists them until they are reaped.
- **Command lines** are read at exec and at fd walks; a process that
  rewrites its title can show an older one.
- **Benchmark scope**: one machine, a synthetic load, a read-only workload
  with the database in memory. The impact on a disk-bound workload is not
  measured. PCP is not compared.
- **No encryption or access control beyond file permissions**: the data
  directory holds command lines and connection endpoints in plain Parquet
  files, readable by root and the `clifr` group (`/var/lib/clifr` is
  root:clifr 0750). Add only trusted administrators to the group, and use
  `--redact` for secrets in command lines. A member sees more than an
  ordinary user can: every user's open files, working directories and
  sockets (normally their owner's and root's), the kernel log even with
  `kernel.dmesg_restrict=1`, and processes that `/proc`'s `hidepid` hides.
  The network features are off by default: `--serve` needs a token for
  every request, `--metrics` listens only on loopback unless given TLS
  (basic auth optional), both use TLS off loopback, and both bound their
  connections (64 and 32) and the work done for clients that fail to
  authenticate, so they cannot take the recorder's memory or CPU.
- **`clifr --host` and pinning**: clifrd's self-signed certificate is pinned
  on first use, but a certificate that a system CA (or `--tls-ca`) issued
  for the host's name is accepted in its place, as a browser would accept
  it; with `--tls-ca` only that CA is trusted.
- **Recordings from other machines are input**: `clifr` reads a bundle or a
  `--host` recording with DuckDB, locked to reading that directory (no
  extensions, no other files, no network), but its Parquet reader is C++.
  Read recordings you do not trust as an ordinary user, not with sudo:
  reading them needs no privilege.

## License

Copyright © 2026 Jorge L. Rueda B.

clifr is licensed under the [GNU Affero General Public License v3.0](LICENSE)
(`AGPL-3.0-only`). The eBPF programs are `GPL-2.0-only OR BSD-2-Clause`, the
sos plugin `GPL-2.0-only`. See [LICENSING.md](LICENSING.md); contributions are
signed off under the [Developer Certificate of Origin](DCO)
([CONTRIBUTING.md](CONTRIBUTING.md)).
