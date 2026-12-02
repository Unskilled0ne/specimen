"""Static triage: identity, structure, entropy and embedded indicators. Never executes the sample."""

from __future__ import annotations

import hashlib
import io
import ipaddress
import math
import re
from collections import Counter
from dataclasses import asdict, dataclass, field

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile

# e_machine -> (canonical name, qemu-user binary)
ARCHITECTURES = {
    "EM_X86_64": ("x86_64", None),
    "EM_386": ("i386", "qemu-i386"),
    "EM_ARM": ("arm", "qemu-arm"),
    "EM_AARCH64": ("aarch64", "qemu-aarch64"),
    "EM_MIPS": ("mips", "qemu-mips"),
    "EM_PPC": ("powerpc", "qemu-ppc"),
    "EM_PPC64": ("powerpc64", "qemu-ppc64"),
    "EM_SH": ("sh4", "qemu-sh4"),
    "EM_68K": ("m68k", "qemu-m68k"),
    "EM_SPARC": ("sparc", "qemu-sparc"),
    "EM_RISCV": ("riscv64", "qemu-riscv64"),
}

URL_RE = re.compile(rb"(?:https?|ftp|tftp|stratum\+tcp|stratum\+ssl)://[\x21-\x7e]{3,200}", re.I)
IPV4_RE = re.compile(rb"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?![\d.])")
DOMAIN_RE = re.compile(rb"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24})\b", re.I)
MONERO_RE = re.compile(rb"\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b")
SSH_KEY_RE = re.compile(rb"ssh-(?:rsa|ed25519|dss) AAAA[0-9A-Za-z+/]{40,}={0,2}")
# File extensions and library names that look like domains but are not.
NOT_DOMAINS = re.compile(
    rb"\.(?:so|c|h|o|a|py|sh|txt|log|conf|cfg|pid|lock|tmp|bak|json|xml|html?|php|js|css|png|jpg|gif|ko|bin|"
    rb"dat|db|out|elf|exe|dll|local|gz|tar|zip|service|socket|timer|target|d)$",
    re.I,
)
# Top-level domains seen in honeypot payloads. A closed list keeps section names
# (.data.rel.ro), glibc tunables (glibc.malloc.check) and file names out of the IOCs.
TLDS = set(
    "com net org info biz io co me tv cc ws pw xyz top online site club live icu buzz fun space website "
    "store shop tech cloud host link click work world life pro app dev su ru cn ua by kz ir in id vn th my "
    "sg hk tw jp kr br ar mx cl pe co uk de fr nl be ch at it es pt pl cz ro bg gr tr eu us ca au nz za ng "
    "ke eg ma tk ml ga cf gq onion".split()
)
SECTION_WORDS = {
    b"data",
    b"rel",
    b"text",
    b"bss",
    b"rodata",
    b"init",
    b"fini",
    b"got",
    b"plt",
    b"note",
    b"gnu",
    b"debug",
    b"eh_frame",
    b"tbss",
    b"tdata",
    b"ctors",
    b"dtors",
    b"glibc",
    b"arm",
    b"mips",
}
# Hosts that appear in toolchain and libc strings of perfectly normal binaries.
BENIGN_HOSTS = re.compile(
    r"(?:^|\.)(?:debian\.org|gnu\.org|sourceware\.org|kernel\.org|busybox\.net|uclibc(?:-ng)?\.org|"
    r"musl-libc\.org|gcc\.gnu\.org|ubuntu\.com|launchpad\.net|dkuug\.dk|openssl\.org|zlib\.net)$"
)
INTERESTING_PATHS = re.compile(
    rb"/(?:etc/(?:cron[\w./-]*|rc\.local|init\.d[\w./-]*|passwd|shadow|ld\.so\.preload|profile[\w./-]*|"
    rb"systemd/system[\w./-]*|hosts)|root/\.ssh[\w./-]*|dev/(?:watchdog|misc/watchdog|shm)[\w./-]*|"
    rb"proc/(?:net/(?:tcp|route)|cpuinfo|self/exe)|var/run[\w./-]*|tmp/[\w./-]+|bin/busybox)"
)


@dataclass
class StaticReport:
    sha256: str
    sha1: str
    md5: str
    size: int
    file_type: str
    entropy: float
    elf: dict | None = None
    script: dict | None = None
    indicators: dict = field(default_factory=dict)
    packed: bool = False
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return round(-sum(c / total * math.log2(c / total) for c in counts.values()), 3)


def sniff_type(data: bytes) -> str:
    if data.startswith(b"\x7fELF"):
        return "elf"
    if data.startswith(b"MZ"):
        return "pe"
    if data.startswith(b"#!"):
        return "script"
    if data[:2] == b"\x1f\x8b":
        return "gzip"
    if data.startswith(b"PK\x03\x04"):
        return "zip"
    sample = data[:4096]
    if sample and sum(32 <= b < 127 or b in (9, 10, 13) for b in sample) / len(sample) > 0.95:
        return "script" if re.search(rb"\b(?:wget|curl|tftp|chmod|cd /tmp|echo|busybox)\b", sample) else "text"
    return "data"


def extract_strings(data: bytes, minimum: int = 6) -> list[bytes]:
    ascii_strings = re.findall(rb"[\x20-\x7e]{%d,}" % minimum, data)
    utf16 = [s.replace(b"\x00", b"") for s in re.findall(rb"(?:[\x20-\x7e]\x00){%d,}" % minimum, data)]
    return ascii_strings + utf16


def _public_ip(text: str) -> str | None:
    host = text.split(":", 1)[0]
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return None
    return text if address.is_global else None


def _host(url: str) -> str:
    return re.sub(r"^[a-z+]+://", "", url, flags=re.I).split("/", 1)[0].split(":", 1)[0].lower()


def extract_indicators(data: bytes) -> dict:
    strings = extract_strings(data, 4)
    blob = b"\n".join(strings)
    urls = sorted(
        {
            url
            for raw in URL_RE.findall(blob)
            if not BENIGN_HOSTS.search(_host(url := raw.decode(errors="replace").rstrip("'\";,)>.")))
        }
    )
    ips = sorted({ip for raw in IPV4_RE.findall(blob) if (ip := _public_ip(raw.decode()))})
    domains = set()
    for raw in DOMAIN_RE.findall(blob):
        if (
            raw.split(b".", 1)[0].lower() in SECTION_WORDS
            or NOT_DOMAINS.search(raw)
            or re.fullmatch(rb"[\d.]+", raw)
            or raw.count(b".") > 6
        ):
            continue
        domain = raw.decode().lower()
        if domain.rsplit(".", 1)[-1] in TLDS and not BENIGN_HOSTS.search(domain):
            domains.add(domain)
    for url in urls:
        host = _host(url)
        if host and not re.fullmatch(r"[\d.]+", host):
            domains.add(host)
    return {
        "urls": urls,
        "ipv4": ips,
        "domains": sorted(domains),
        "monero_wallets": sorted({w.decode() for w in MONERO_RE.findall(blob)}),
        "ssh_keys": sorted({k.decode()[:80] + "..." for k in SSH_KEY_RE.findall(blob)}),
        "paths": sorted({p.decode() for p in INTERESTING_PATHS.findall(blob)})[:50],
    }


def analyse_elf(data: bytes) -> tuple[dict, list[str]]:
    notes: list[str] = []
    elf = ELFFile(io.BytesIO(data))
    machine = elf["e_machine"]
    arch, qemu = ARCHITECTURES.get(machine, (machine, None))
    if machine == "EM_MIPS" and elf.little_endian:
        arch, qemu = "mipsel", "qemu-mipsel"
    sections = []
    names = set()
    for section in elf.iter_sections():
        names.add(section.name)
        if section["sh_type"] == "SHT_NOBITS" or not section["sh_size"]:
            continue
        body = section.data()
        sections.append({"name": section.name, "size": len(body), "entropy": shannon_entropy(body)})
    interpreter = None
    for segment in elf.iter_segments():
        if segment["p_type"] == "PT_INTERP":
            interpreter = segment.get_interp_name()
    imports: list[str] = []
    dynsym = elf.get_section_by_name(".dynsym")
    if dynsym is not None:
        imports = sorted({s.name for s in dynsym.iter_symbols() if s.name and s["st_shndx"] == "SHN_UNDEF"})
    stripped = ".symtab" not in names
    if stripped:
        notes.append("stripped: no symbol table")
    if interpreter is None:
        notes.append("statically linked")
    if not sections:
        notes.append("no section headers: sections removed or packed")
    return {
        "arch": arch,
        "qemu": qemu,
        "bits": elf.elfclass,
        "endianness": "little" if elf.little_endian else "big",
        "type": elf["e_type"],
        "entrypoint": hex(elf["e_entry"]),
        "interpreter": interpreter,
        "static": interpreter is None,
        "stripped": stripped,
        "sections": sections,
        "imports": imports[:200],
    }, notes


def analyse_script(data: bytes) -> dict:
    text = data.decode("utf-8", errors="replace")
    downloads = re.findall(r"\b(wget|curl|tftp|ftpget)\b[^\n;|&]*", text)
    archs = sorted(
        set(re.findall(r"\b(x86(?:_64)?|i[3-6]86|arm[4-7]?|aarch64|mips(?:el)?|mpsl|ppc|m68k|sh4|spc|arc)\b", text))
    )
    return {
        "interpreter": text.splitlines()[0][2:].strip() if text.startswith("#!") else None,
        "lines": text.count("\n") + 1,
        "download_commands": [d.strip()[:200] for d in downloads][:50],
        "architectures_referenced": archs,
        "multi_arch_dropper": len(archs) >= 3 and bool(downloads),
    }


def analyse(data: bytes) -> StaticReport:
    report = StaticReport(
        sha256=hashlib.sha256(data).hexdigest(),
        sha1=hashlib.sha1(data).hexdigest(),
        md5=hashlib.md5(data).hexdigest(),
        size=len(data),
        file_type=sniff_type(data),
        entropy=shannon_entropy(data),
    )
    if report.file_type == "elf":
        try:
            report.elf, notes = analyse_elf(data)
            report.notes += notes
        except (ELFError, ValueError, KeyError) as exc:
            report.notes.append(f"malformed ELF: {exc}")
        except Exception as exc:  # noqa: BLE001 - hostile ELF headers can break the parser in any way
            report.notes.append(f"ELF parser error: {type(exc).__name__}: {exc}")
    elif report.file_type == "script":
        report.script = analyse_script(data)
    report.indicators = extract_indicators(data)
    if b"UPX!" in data[:4096] or b"UPX!" in data[-4096:]:
        report.packed = True
        report.notes.append("UPX packed")
    elif report.file_type == "elf" and report.entropy > 7.2:
        report.packed = True
        report.notes.append(f"high entropy {report.entropy}: likely packed or encrypted")
    return report
