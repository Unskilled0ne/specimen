> **Moved.** This project now lives in [`defense-stack/specimen`](https://github.com/Unskilled0ne/defense-stack/tree/main/specimen) with its full history. This repository is archived.

# Specimen

**Automated triage for malware captured by honeypots.** Specimen takes every payload an attacker downloads into [ShadowPot](https://github.com/Unskilled0ne/shadowpot), detonates it in an isolated container for whichever CPU it was built for (x86-64, ARM, MIPS, PowerPC and more), maps what it *did* to MITRE ATT&CK with the syscall that proves each technique, and publishes the result as STIX 2.1 for OpenCTI, a hash list for Wazuh and a message for Discord.

*Built by [Vasilis Tsiamouras](https://github.com/Unskilled0ne) as part of a self-hosted detection and response lab.*

```mermaid
flowchart LR
    A[Attacker on the honeypot] -->|wget/curl payload| SP[ShadowPot<br/>SSRF-safe capture]
    SP -->|payload_*.quarantine<br/>+ event log| W[specimen watch]
    subgraph Specimen
        W --> S[Static<br/>ELF, entropy, IOCs]
        W --> Y[YARA-X<br/>family + capability rules]
        W --> D[Sandbox<br/>strace / qemu-user]
        D --> B[Behaviour parser<br/>syscalls to ATT&CK]
        S & Y & B --> R[Verdict, score,<br/>report.md / report.json]
    end
    R -->|STIX 2.1 bundle| O[OpenCTI]
    R -->|CDB hash list| Z[Wazuh rule 100700]
    R -->|event| H[Herald to Discord]
```

## Why this is different from "run it in a VM"

Most payloads dropped on SSH and Telnet honeypots are IoT bots built for routers, not for the x86 server that caught them. Specimen reads the ELF header, picks the matching `qemu-user` emulator and records the **guest's** syscalls, so an ARM Mirai variant is analysed as completely as a native binary. qemu-user prints socket addresses and `prctl` names as raw pointers, so the emulator itself is traced on the host side for exactly those calls, which recovers the decoded C2 address and the name the bot disguises itself as.

Every ATT&CK technique in a report carries its evidence, which is the syscall line or rule that produced it. A reviewer can check each mapping without trusting the tool:

| Technique | Tactic | Source | Evidence |
| --- | --- | --- | --- |
| T1036.005 Match Legitimate Name | defense-evasion | sandbox | `prctl(PR_SET_NAME, "[kworker/0:1]") = 0` |
| T1053.003 Cron | persistence | sandbox | `openat(AT_FDCWD,"/etc/cron.d/x",O_WRONLY\|O_CREAT…) = -1 errno=30 (Read-only file system)` |
| T1070.004 File Deletion | defense-evasion | sandbox | `unlink("./sample") = 0` |
| T1071 Application Layer Protocol | command-and-control | sandbox | `connect to 198.51.100.23:6667` |
| T1105 Ingress Tool Transfer | command-and-control | sandbox, yara, static | `execve("/opt/stubs/wget", ["wget", "http://…/bins/x.mips", …])` |

*(from the tests' benign ARM sample, detonated under qemu-arm)*

## Isolation

The sample never runs on the host. Each detonation is a fresh container:

| Control | Effect |
| --- | --- |
| `--network none` | Only loopback exists. C2 beacons, scans and downloads fail with `ENETUNREACH` *after* the `connect()` that reveals their target. |
| `--read-only` root, 64 MB tmpfs `/tmp` | Persistence attempts are recorded as `EROFS` failures instead of succeeding. |
| `--cap-drop ALL`, `no-new-privileges`, uid 65534 | No path to root inside the container. |
| `--pids-limit 128`, 256 MB RAM, 1 CPU, 256 fds, wall-clock kill | Fork bombs and miners are contained (tested). |
| Sample bind-mounted read-only, copied in | The quarantined original is never modified. |
| Inert tool stubs (`wget`, `curl`, `iptables`, `crontab`, …) | Droppers' calls are recorded with full arguments instead of failing silently. |
| `SPECIMEN_RUNTIME=runsc` | Optional gVisor runtime: a user-space kernel between the sample and the host kernel. |

The tests prove the isolation holds: a probe script finds no default route and cannot open a TCP connection, and a fork bomb is contained within its time limit.

## What it extracts

- **Identity:** SHA-256/SHA-1/MD5, size, type, Shannon entropy (whole file and per section).
- **ELF structure:** architecture and endianness, static or dynamic linking, interpreter, stripped symbols, missing section headers, UPX or high-entropy packing. Malformed headers from hostile samples are reported, never crash the pipeline.
- **Embedded indicators:** URLs, public IPv4 addresses, domains filtered against a TLD allowlist and toolchain noise (`data.rel.ro`, `glibc.malloc`, `debian.org`), Monero wallets, SSH keys, and paths such as `/dev/watchdog` and `/proc/net/tcp`.
- **YARA-X** (VirusTotal's Rust YARA engine): family rules (Mirai-like, Gafgyt-like, XMRig) that require several independent artefacts, and capability rules (multi-arch dropper, SSH key implant, cron persistence, anti-forensics, UPX). Every rule has positive and negative tests.
- **Behaviour:** processes and argv, file writes, deletions and sensitive reads, network attempts, process renaming, signals sent to other processes (competitor killing), anti-debugging `ptrace`, raw sockets and listeners. Mapped to 27 ATT&CK techniques.

The verdict combines family matches, observed behaviour, C2 attempts and persistence into a 0–100 score.

## Usage

```bash
pip install -e '.[dev]'
docker build -t specimen-sandbox:local sandbox/

specimen analyze suspicious.bin                  # Markdown report
specimen analyze suspicious.bin --format json    # full report with traces
specimen analyze suspicious.bin --format stix    # STIX 2.1 bundle
specimen analyze suspicious.bin --no-detonate    # static + YARA only
```

`analyze` exits 1 when the verdict is suspicious or malicious, so it can gate a CI job.

### Continuous mode with ShadowPot

```bash
specimen watch \
  --quarantine /srv/shadowpot/quarantine \
  --events     /srv/shadowpot/logs/shadowpot.json \
  --reports    /var/lib/specimen/reports \
  --outbox     /var/lib/specimen/stix-outbox \
  --wazuh-list /var/lib/specimen/wazuh/specimen-malware \
  --herald-url http://127.0.0.1:9095/event
```

For each new capture it joins the sample to the honeypot event that downloaded it (URL, attacker IP, session), then writes `report.md`, `report.json`, `bundle.json` and `trace.log`.

## Outputs

**OpenCTI.** The STIX bundle contains a `file` with its hashes, a `malware` object (types inferred from family and capabilities), a SHA-256 `indicator`, `attack-pattern`s linked with `uses` relationships that quote the evidence, C2 addresses as `communicates-with` plus their own indicators, download URLs, the attacker's IP, and a `report` that groups everything. IDs are UUIDv5 over stable values, so re-analysis updates objects instead of duplicating them.

**Wazuh.** Each malicious hash is added to the `specimen-malware` CDB list. `specimen wazuh-rule` prints rule 100700, which checks every file-integrity event's `sha256_after` against the list. A payload first seen on the honeypot then raises a level 13 alert if it ever appears on a monitored host.

**Discord.** The report summary is posted through [Herald](https://github.com/Unskilled0ne/homelab) to `#orange-soapstone`.

## Tests

```bash
pytest -v      # 56 tests; sandbox tests need Docker
```

No live malware is stored or downloaded. `tests/fixtures/beacon.c` is a benign program that *behaves* like an IoT bot: it renames itself `[kworker/0:1]`, deletes its binary, tries to write a cron job, reads `/proc/net/tcp` and `/dev/watchdog`, and connects to an RFC 5737 documentation address on port 6667. The tests cross-compile it for x86-64, ARM and MIPS in a container and detonate each build. `tests/fixtures/dropper.sh` is a benign Mirai-style loader. CI runs all of this on every push.

## Limitations

- An strace-based sandbox can be detected: a sample that checks `TracerPid` or times its own syscalls may behave differently. `ptrace(PTRACE_TRACEME)` checks are reported as T1622.
- qemu-user emulates a CPU, not a device. Payloads that need a specific router's files or kernel features may exit early; the static and YARA results still apply.
- Without network access, multi-stage payloads stop at the first download. The URLs they tried to fetch are reported instead.
- Containers share the host kernel; use `SPECIMEN_RUNTIME=runsc` (gVisor) when analysing untrusted samples outside a lab.

## License

MIT
