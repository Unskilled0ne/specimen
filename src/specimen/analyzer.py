"""Analyse one sample end to end: static, YARA-X, detonation, behaviour, verdict."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from specimen import behavior as behavior_mod
from specimen import sandbox, static, yarascan
from specimen.behavior import TECHNIQUES

VERSION = "0.1.0"


def merge_techniques(yara: list[dict], behaviour: dict | None, static_report: dict) -> list[dict]:
    """Behaviour is evidence; YARA and static indicators add capability-only techniques."""
    merged: dict[str, dict] = {t["id"]: dict(t, sources=["sandbox"]) for t in (behaviour or {}).get("techniques", [])}

    def add(tid: str, source: str, evidence: str):
        if tid not in TECHNIQUES:
            return
        entry = merged.setdefault(
            tid, {"id": tid, "name": TECHNIQUES[tid][0], "tactic": TECHNIQUES[tid][1], "evidence": [], "sources": []}
        )
        if source not in entry["sources"]:
            entry["sources"].append(source)
        if evidence not in entry["evidence"] and len(entry["evidence"]) < 5:
            entry["evidence"].append(evidence)

    for match in yara:
        for tid in match["mitre"]:
            add(tid, "yara", f"YARA {match['rule']}")
    indicators = static_report["indicators"]
    if indicators.get("monero_wallets") or any(u.lower().startswith("stratum") for u in indicators.get("urls", [])):
        add("T1496", "static", "Monero wallet or stratum URL embedded")
    if (static_report.get("script") or {}).get("download_commands"):
        add("T1105", "static", "download commands in script")
    return sorted(merged.values(), key=lambda t: t["id"])


def score(yara: list[dict], techniques: list[dict], behaviour: dict | None) -> int:
    """0-100. A family match or observed C2/persistence makes a sample clearly malicious."""
    points = 0
    if any(m.get("family") for m in yara):
        points += 50
    points += 10 * len([m for m in yara if m.get("capability")])
    observed = [t for t in techniques if "sandbox" in t["sources"]]
    points += 8 * len(observed)
    if behaviour and behaviour.get("network"):
        points += 15
    if any(t["tactic"] == "persistence" and "sandbox" in t["sources"] for t in techniques):
        points += 15
    return min(points, 100)


def verdict(points: int) -> str:
    return "malicious" if points >= 60 else "suspicious" if points >= 25 else "unknown"


def summarise(report: dict) -> str:
    s = report["static"]
    kind = f"{s['elf']['arch']} ELF" if s.get("elf") else s["file_type"]
    families = sorted({m["family"] for m in report["yara"] if m.get("family")})
    beh = report.get("behavior") or {}
    parts = [f"{report['verdict'].capitalize()} {kind} ({s['size']} bytes, score {report['score']})."]
    if families:
        parts.append(f"YARA: {', '.join(families)}.")
    if beh.get("network"):
        parts.append("C2 attempts: " + ", ".join(f"{n['ip']}:{n['port']}" for n in beh["network"][:5]) + ".")
    if beh.get("downloads"):
        parts.append(f"Downloads {len(beh['downloads'])} URL(s).")
    if report["techniques"]:
        parts.append("ATT&CK: " + ", ".join(t["id"] for t in report["techniques"]) + ".")
    return " ".join(parts)


def analyse_file(
    path: str | Path,
    detonate: bool = True,
    seconds: int = 30,
    source: dict | None = None,
    rule_dirs: tuple[str, ...] = (),
) -> dict:
    path = Path(path)
    data = path.read_bytes()
    static_report = static.analyse(data).to_dict()
    yara = yarascan.scan(data, rule_dirs)

    detonation = None
    behaviour = None
    mode = sandbox.choose_mode(static_report)
    if detonate and mode:
        result = sandbox.detonate(str(path), mode, seconds)
        detonation = {
            "mode": result.mode,
            "exit_status": result.exit_status,
            "timed_out": result.timed_out,
            "error": result.error,
            "output": result.output[:4000],
        }
        if not result.error:
            behaviour = behavior_mod.analyse(result.trace, result.host_trace, mode)
        detonation["trace"] = result.trace
        detonation["host_trace"] = result.host_trace
    elif detonate:
        detonation = {"mode": None, "error": f"cannot detonate {static_report['file_type']} samples"}

    techniques = merge_techniques(yara, behaviour, static_report)
    points = score(yara, techniques, behaviour)
    report = {
        "specimen_version": VERSION,
        "analysed_at": datetime.now(UTC).isoformat(),
        "source": source or {},
        "static": static_report,
        "yara": yara,
        "detonation": detonation,
        "behavior": behaviour,
        "techniques": techniques,
        "score": points,
        "verdict": verdict(points),
    }
    report["summary"] = summarise(report)
    return report


def markdown(report: dict) -> str:
    s, beh = report["static"], report.get("behavior") or {}
    lines = [
        f"# Specimen report: `{s['sha256']}`",
        "",
        f"**Verdict:** {report['verdict']} (score {report['score']}/100)  ",
        f"**Summary:** {report['summary']}",
        "",
        "## Identity",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| SHA-256 | `{s['sha256']}` |",
        f"| SHA-1 | `{s['sha1']}` |",
        f"| MD5 | `{s['md5']}` |",
        f"| Size | {s['size']} bytes |",
        f"| Type | {s['file_type']} |",
        f"| Entropy | {s['entropy']} |",
    ]
    if s.get("elf"):
        e = s["elf"]
        lines += [
            f"| Architecture | {e['arch']} {e['bits']}-bit {e['endianness']}-endian |",
            f"| Linking | {'static' if e['static'] else 'dynamic (' + str(e['interpreter']) + ')'} |",
            f"| Stripped | {e['stripped']} |",
        ]
    for key in ("url", "src_ip", "session_id", "first_seen"):
        if report["source"].get(key):
            lines.append(f"| Honeypot {key.replace('_', ' ')} | `{report['source'][key]}` |")
    if s["notes"]:
        lines += ["", "Notes: " + "; ".join(s["notes"])]
    lines += ["", "## YARA-X", ""]
    lines += [f"- **{m['rule']}**: {m['description']} ({', '.join(m['strings'])})" for m in report["yara"]] or [
        "No matches."
    ]
    lines += ["", "## ATT&CK", "", "| Technique | Tactic | Source | Evidence |", "| --- | --- | --- | --- |"]
    for t in report["techniques"]:
        evidence = "<br>".join(f"`{e[:120]}`" for e in t["evidence"][:2])
        lines.append(f"| {t['id']} {t['name']} | {t['tactic']} | {', '.join(t['sources'])} | {evidence} |")
    det = report.get("detonation") or {}
    lines += ["", "## Detonation", ""]
    if det.get("error"):
        lines.append(f"Not detonated: {det['error']}")
    elif det:
        lines.append(f"Mode `{det['mode']}`, exit {det['exit_status']}, timed out: {det['timed_out']}.")
        if beh.get("network"):
            lines += ["", "Network attempts:", ""] + [
                f"- `{n['ip']}:{n['port']}` ({n['syscall']}, {n['result']})" for n in beh["network"][:20]
            ]
        if beh.get("downloads"):
            lines += ["", "Downloads:", ""] + [f"- `{u}`" for u in beh["downloads"][:20]]
        if beh.get("files_written"):
            lines += ["", "File writes:", ""] + [f"- `{f['path']}` ({f['result']})" for f in beh["files_written"][:20]]
        if beh.get("renamed_to"):
            lines += ["", "Process renamed to: " + ", ".join(f"`{n}`" for n in beh["renamed_to"])]
    ind = s["indicators"]
    lines += ["", "## Embedded indicators", ""]
    for key in ("urls", "ipv4", "domains", "monero_wallets", "ssh_keys", "paths"):
        if ind.get(key):
            lines.append(f"- **{key}**: " + ", ".join(f"`{v}`" for v in ind[key][:20]))
    return "\n".join(lines) + "\n"
