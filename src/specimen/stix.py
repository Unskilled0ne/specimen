"""STIX 2.1 bundle for one analysed sample.

IDs are UUIDv5 over stable values (hashes, addresses, ATT&CK IDs), so re-analysing a
sample produces the same objects and OpenCTI updates instead of duplicating them.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import stix2

NAMESPACE = uuid.UUID("5d0b3a9e-7c41-4f6e-9c2a-6a1f0d9e5b77")
AUTHOR_NAME = "Specimen"
MALWARE_TYPES = {
    "Mirai": ["bot", "ddos"],
    "Gafgyt": ["bot", "ddos"],
    "XMRig": ["resource-exploitation"],
}
CAPABILITY_TYPES = {"dropper": "dropper", "persistence": "backdoor"}


def _id(kind: str, *parts: str) -> str:
    return f"{kind}--{uuid.uuid5(NAMESPACE, '|'.join(parts))}"


def _author() -> stix2.Identity:
    return stix2.Identity(id=_id("identity", AUTHOR_NAME), name=AUTHOR_NAME, identity_class="system")


def malware_name(report: dict) -> str:
    families = sorted({m["family"] for m in report["yara"] if m.get("family")})
    return " / ".join(families) if families else f"Honeypot sample {report['static']['sha256'][:12]}"


def build_bundle(report: dict, score: int = 80) -> stix2.Bundle:
    static, behavior = report["static"], report.get("behavior") or {}
    sha256 = static["sha256"]
    author = _author()
    now = datetime.now(UTC)
    common = {"created_by_ref": author.id, "allow_custom": True}
    objects: list = [author]

    file_obj = stix2.File(
        id=_id("file", sha256),
        hashes={"SHA-256": sha256, "SHA-1": static["sha1"], "MD5": static["md5"]},
        size=static["size"],
        name=report.get("source", {}).get("filename") or f"{sha256[:16]}.bin",
        custom_properties={"x_opencti_score": score},
        allow_custom=True,
    )
    objects.append(file_obj)

    families = sorted({m["family"] for m in report["yara"] if m.get("family")})
    malware_types = sorted(
        {t for f in families for t in MALWARE_TYPES.get(f, [])}
        | {CAPABILITY_TYPES[m["capability"]] for m in report["yara"] if m.get("capability") in CAPABILITY_TYPES}
    ) or ["unknown"]
    arch = (static.get("elf") or {}).get("arch")
    malware = stix2.Malware(
        id=_id("malware", sha256),
        name=malware_name(report),
        is_family=False,
        malware_types=malware_types,
        description=report["summary"],
        sample_refs=[file_obj.id],
        architecture_execution_envs=[arch] if arch in ("x86", "x86-64", "arm", "mips", "powerpc", "sparc") else None,
        labels=["honeypot", "specimen", *[f.lower() for f in families]],
        **common,
    )
    objects.append(malware)

    pattern = f"[file:hashes.'SHA-256' = '{sha256}']"
    indicator = stix2.Indicator(
        id=_id("indicator", pattern),
        name=f"{malware.name} ({sha256[:12]})",
        pattern=pattern,
        pattern_type="stix",
        valid_from=now,
        indicator_types=["malicious-activity"],
        labels=["specimen"],
        custom_properties={"x_opencti_score": score, "x_opencti_main_observable_type": "StixFile"},
        **common,
    )
    objects.append(indicator)
    objects.append(_rel("indicates", indicator.id, malware.id, common))
    objects.append(_rel("based-on", indicator.id, file_obj.id, common))

    for technique in report.get("techniques", []):
        attack = stix2.AttackPattern(
            id=_id("attack-pattern", technique["id"]),
            name=technique["name"],
            external_references=[
                {
                    "source_name": "mitre-attack",
                    "external_id": technique["id"],
                    "url": f"https://attack.mitre.org/techniques/{technique['id'].replace('.', '/')}/",
                }
            ],
            custom_properties={"x_mitre_id": technique["id"]},
            **common,
        )
        objects.append(attack)
        objects.append(
            _rel("uses", malware.id, attack.id, common, description="; ".join(technique.get("evidence", [])[:3]))
        )

    for entry in behavior.get("network", []):
        ip = entry["ip"]
        cls, kind = (stix2.IPv6Address, "ipv6-addr") if ":" in ip else (stix2.IPv4Address, "ipv4-addr")
        address = cls(value=ip, custom_properties={"x_opencti_score": score}, allow_custom=True)
        objects.append(address)
        objects.append(
            _rel(
                "communicates-with",
                malware.id,
                address.id,
                common,
                description=f"{entry['syscall']} to port {entry['port']} in the sandbox",
            )
        )
        c2_pattern = f"[{kind}:value = '{ip}']"
        c2 = stix2.Indicator(
            id=_id("indicator", c2_pattern),
            name=f"{ip} (C2 of {malware.name})",
            pattern=c2_pattern,
            pattern_type="stix",
            valid_from=now,
            indicator_types=["malicious-activity"],
            custom_properties={"x_opencti_score": score, "x_opencti_main_observable_type": kind.title()},
            **common,
        )
        objects += [c2, _rel("indicates", c2.id, malware.id, common), _rel("based-on", c2.id, address.id, common)]

    urls = set(behavior.get("downloads", [])) | set(static["indicators"].get("urls", []))
    if report.get("source", {}).get("url"):
        urls.add(report["source"]["url"])
    for value in sorted(urls)[:50]:
        url = stix2.URL(value=value, allow_custom=True)
        objects += [url, _rel("related-to", malware.id, url.id, common)]

    attacker = report.get("source", {}).get("src_ip")
    if attacker:
        cls = stix2.IPv6Address if ":" in attacker else stix2.IPv4Address
        address = cls(value=attacker, allow_custom=True)
        objects += [
            address,
            _rel(
                "related-to", file_obj.id, address.id, common, description="Honeypot visitor that delivered this sample"
            ),
        ]

    stix_report = stix2.Report(
        id=_id("report", sha256),
        name=f"Specimen analysis: {malware.name} {sha256[:12]}",
        report_types=["malware"],
        published=now,
        description=report["summary"],
        object_refs=[o.id for o in objects if o.id != author.id],
        labels=["specimen"],
        **common,
    )
    objects.append(stix_report)
    return stix2.Bundle(objects=objects, allow_custom=True)


def _rel(kind: str, source: str, target: str, common: dict, description: str | None = None):
    return stix2.Relationship(
        id=_id("relationship", kind, source, target),
        relationship_type=kind,
        source_ref=source,
        target_ref=target,
        description=description or None,
        **common,
    )
