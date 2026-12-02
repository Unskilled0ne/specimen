"""Turn strace / qemu-user -strace output into behaviours and ATT&CK techniques.

Both trace formats share `PID [time] syscall(args) = result`; strace prints argv as
["a", "b"] and qemu as {"a","b",NULL}, which the string-based extraction below treats
the same way. Every technique carries the trace lines that justify it, so a reviewer
can check a mapping instead of trusting it.
"""

from __future__ import annotations

import re
from collections import defaultdict

LINE_RE = re.compile(r"^(?P<pid>\d+)\s+(?:\d\d:\d\d:\d\d\.\d+\s+)?(?P<call>[a-z_0-9]+)\((?P<rest>.*)$")
CSTRING_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')
INET_RE = re.compile(r'sin_port=htons\((\d+)\),\s*sin_addr=inet_addr\("([\d.]+)"\)')
INET6_RE = re.compile(r'sin6_port=htons\((\d+)\).*?inet_pton\(AF_INET6,\s*"([0-9a-fA-F:.]+)"')
URL_RE = re.compile(r"(?:https?|ftp|tftp)://[^\s\"']+", re.I)
PROC_PID_RE = re.compile(r"^/proc/(\d+)/(?:cmdline|exe|status|stat|maps|comm)$")
SELF_NAMES = {"./sample", "/tmp/run/sample", "sample"}

WRITE_FLAGS = ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND")
DOWNLOADERS = {"wget", "curl", "tftp", "ftpget", "busybox", "nc", "ncat"}
KERNEL_THREAD = re.compile(r"^\[?(?:kworker|ksoftirqd|kthreadd|migration|rcu_|watchdog|jbd2|kswapd)", re.I)
LEGIT_DAEMONS = {"sshd", "systemd", "init", "crond", "dbus-daemon", "httpd", "nginx", "bash", "sh", "telnetd"}

TECHNIQUES = {
    "T1105": ("Ingress Tool Transfer", "command-and-control"),
    "T1059.004": ("Unix Shell", "execution"),
    "T1053.003": ("Cron", "persistence"),
    "T1543.002": ("Systemd Service", "persistence"),
    "T1037.004": ("RC Scripts", "persistence"),
    "T1546.004": ("Unix Shell Configuration Modification", "persistence"),
    "T1098.004": ("SSH Authorized Keys", "persistence"),
    "T1574.006": ("Dynamic Linker Hijacking", "persistence"),
    "T1136.001": ("Local Account", "persistence"),
    "T1070.004": ("File Deletion", "defense-evasion"),
    "T1070.003": ("Clear Command History", "defense-evasion"),
    "T1036.005": ("Match Legitimate Name or Location", "defense-evasion"),
    "T1562.004": ("Disable or Modify System Firewall", "defense-evasion"),
    "T1562.001": ("Disable or Modify Tools", "defense-evasion"),
    "T1222.002": ("Linux and Mac File and Directory Permissions Modification", "defense-evasion"),
    "T1622": ("Debugger Evasion", "defense-evasion"),
    "T1497.001": ("System Checks", "discovery"),
    "T1057": ("Process Discovery", "discovery"),
    "T1049": ("System Network Connections Discovery", "discovery"),
    "T1082": ("System Information Discovery", "discovery"),
    "T1087.001": ("Local Account", "discovery"),
    "T1046": ("Network Service Discovery", "discovery"),
    "T1071.001": ("Web Protocols", "command-and-control"),
    "T1071": ("Application Layer Protocol", "command-and-control"),
    "T1571": ("Non-Standard Port", "command-and-control"),
    "T1489": ("Service Stop", "impact"),
    "T1496": ("Resource Hijacking", "impact"),
}

PERSISTENCE_PATHS = [
    (re.compile(r"^/(?:etc/cron|var/spool/cron|etc/anacrontab)"), "T1053.003"),
    (re.compile(r"^/(?:etc|lib|usr/lib)/systemd/system/|/\.config/systemd/user/"), "T1543.002"),
    (re.compile(r"^/etc/(?:rc\.local|rc\d?\.d/|init\.d/)"), "T1037.004"),
    (re.compile(r"(?:^/etc/profile|^/etc/bash\.bashrc|/\.bashrc$|/\.profile$|/\.bash_profile$)"), "T1546.004"),
    (re.compile(r"/\.ssh/authorized_keys2?$"), "T1098.004"),
    (re.compile(r"^/etc/ld\.so\.preload$"), "T1574.006"),
    (re.compile(r"^/etc/(?:passwd|shadow)$"), "T1136.001"),
]
EXEC_TECHNIQUES = {
    "crontab": "T1053.003",
    "systemctl": "T1543.002",
    "useradd": "T1136.001",
    "adduser": "T1136.001",
    "iptables": "T1562.004",
    "ip6tables": "T1562.004",
    "ufw": "T1562.004",
    "nft": "T1562.004",
    "setenforce": "T1562.001",
    "chattr": "T1222.002",
    "chmod": "T1222.002",
    "pkill": "T1489",
    "killall": "T1489",
    "uname": "T1082",
}


class _Findings:
    def __init__(self):
        self.evidence: dict[str, list[str]] = defaultdict(list)

    def add(self, technique: str, line: str):
        bucket = self.evidence[technique]
        if len(bucket) < 5 and line not in bucket:
            bucket.append(line[:300])


def parse_line(line: str) -> tuple[int, str, str] | None:
    match = LINE_RE.match(line.strip())
    if not match:
        return None
    return int(match["pid"]), match["call"], match["rest"]


def analyse(trace: str, host_trace: str = "", mode: str = "native") -> dict:
    findings = _Findings()
    processes, written, deleted, sensitive_reads, network, renamed, signals, listeners = (
        [],
        [],
        [],
        [],
        [],
        [],
        [],
        [],
    )
    downloads: set[str] = set()
    proc_pids: set[str] = set()
    pids: set[int] = set()
    raw_socket = False

    for line in (trace + "\n" + host_trace).splitlines():
        parsed = parse_line(line)
        if not parsed:
            continue
        pid, call, rest = parsed
        pids.add(pid)
        strings = CSTRING_RE.findall(rest)
        result = rest.rsplit(") = ", 1)[-1].strip() if ") = " in rest else ""

        if call == "execve" and strings:
            path, argv = strings[0], strings[1:]
            if path.startswith("/opt/stubs/") or result.startswith("0") or "unfinished" in rest:
                processes.append({"pid": pid, "path": path.replace("/opt/stubs/", "/usr/bin/"), "argv": argv})
            tool = path.rsplit("/", 1)[-1]
            command = " ".join(argv)
            if tool in DOWNLOADERS or (tool == "busybox" and argv[1:2] and argv[1] in DOWNLOADERS):
                for url in URL_RE.findall(command):
                    downloads.add(url)
                    findings.add("T1105", line)
            if tool in ("sh", "bash", "dash", "ash") and (len(argv) > 1 or mode == "script"):
                findings.add("T1059.004", line)
            if tool in EXEC_TECHNIQUES:
                technique = EXEC_TECHNIQUES[tool]
                if tool == "systemctl" and "enable" not in argv:
                    technique = "T1489" if "stop" in argv else None
                if technique:
                    findings.add(technique, line)
            if tool == "rm" and any(a.endswith("_history") for a in argv):
                findings.add("T1070.003", line)
            if "stratum+tcp" in command or "--donate-level" in command:
                findings.add("T1496", line)

        elif call in ("open", "openat", "creat", "openat2") and strings:
            path = strings[0]
            flags = " ".join(re.findall(r"O_[A-Z_|]+", rest))
            is_write = call == "creat" or any(f in flags for f in WRITE_FLAGS)
            if is_write and not path.startswith(("/tmp/run", "/dev/null", "/dev/tty")):
                written.append({"path": path, "flags": flags, "result": result[:80]})
                for pattern, technique in PERSISTENCE_PATHS:
                    if pattern.search(path):
                        findings.add(technique, line)
                if path.endswith("_history"):
                    findings.add("T1070.003", line)
            elif not is_write:
                if (m := PROC_PID_RE.match(path)) and m.group(1) not in ("self",):
                    proc_pids.add(m.group(1))
                    if len(proc_pids) >= 3:
                        findings.add("T1057", line)
                elif path.startswith("/proc/net/tcp") or path.startswith("/proc/net/udp"):
                    sensitive_reads.append(path)
                    findings.add("T1049", line)
                elif path in ("/proc/cpuinfo", "/etc/issue", "/etc/issue.net", "/proc/version", "/etc/os-release"):
                    sensitive_reads.append(path)
                    findings.add("T1082", line)
                elif path.startswith(("/sys/class/dmi", "/proc/scsi", "/sys/hypervisor", "/proc/1/cgroup")):
                    sensitive_reads.append(path)
                    findings.add("T1497.001", line)
                elif path in ("/etc/passwd", "/etc/shadow"):
                    sensitive_reads.append(path)
                    findings.add("T1087.001", line)

        elif call in ("unlink", "unlinkat", "rmdir") and strings:
            path = strings[-1]
            deleted.append(path)
            if path in SELF_NAMES or path.endswith("/sample"):
                findings.add("T1070.004", line)
            if path.endswith("_history"):
                findings.add("T1070.003", line)

        elif call in ("connect", "sendto"):
            for port, ip in INET_RE.findall(rest) + INET6_RE.findall(rest):
                if ip in ("127.0.0.1", "0.0.0.0", "::1"):
                    continue
                entry = {"ip": ip, "port": int(port), "syscall": call, "result": result[:60]}
                if entry not in network:
                    network.append(entry)

        elif call == "socket" and "SOCK_RAW" in rest:
            raw_socket = True

        elif call == "bind":
            for port, ip in INET_RE.findall(rest):
                listeners.append({"ip": ip, "port": int(port)})

        elif call == "prctl" and "PR_SET_NAME" in rest and strings:
            name = strings[0]
            renamed.append(name)
            if KERNEL_THREAD.match(name) or name.strip("[]").split("/")[0] in LEGIT_DAEMONS:
                findings.add("T1036.005", line)

        elif call in ("kill", "tkill", "tgkill"):
            args = [a.strip() for a in rest.split(")")[0].split(",")]
            if args and args[0].lstrip("-").isdigit() and int(args[0]) not in (0, pid) and "SIGKILL" in rest:
                signals.append({"target": int(args[0]), "signal": "SIGKILL"})
                findings.add("T1489", line)

        elif call == "ptrace" and "PTRACE_TRACEME" in rest:
            findings.add("T1622", line)

        elif call in ("chmod", "fchmodat", "fchmod"):
            findings.add("T1222.002", line)

    if mode == "script":
        findings.evidence.setdefault("T1059.004", ["sample is a shell script"])

    destinations = {(n["ip"], n["port"]) for n in network}
    for ip, port in sorted(destinations):
        evidence = f"connect to {ip}:{port}"
        if port in (80, 443, 8080, 8443):
            findings.add("T1071.001", evidence)
        elif port in (6667, 6697, 53):
            findings.add("T1071", evidence)
        else:
            findings.add("T1571", evidence)
    if len({ip for ip, _ in destinations}) >= 5:
        findings.add("T1046", f"connection attempts to {len({ip for ip, _ in destinations})} distinct hosts")

    techniques = [
        {"id": tid, "name": TECHNIQUES[tid][0], "tactic": TECHNIQUES[tid][1], "evidence": ev}
        for tid, ev in sorted(findings.evidence.items())
    ]
    return {
        "processes": processes[:100],
        "process_count": len(pids),
        "files_written": written[:100],
        "files_deleted": deleted[:100],
        "sensitive_reads": sorted(set(sensitive_reads)),
        "network": network[:200],
        "downloads": sorted(downloads),
        "renamed_to": renamed,
        "signals": signals[:50],
        "listeners": listeners,
        "raw_socket": raw_socket,
        "techniques": techniques,
    }
