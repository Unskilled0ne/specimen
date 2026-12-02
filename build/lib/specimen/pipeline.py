"""Watch ShadowPot's quarantine and publish each new sample's analysis.

For every `payload_<sha256-prefix>.quarantine` not yet analysed:
  1. find the honeypot event that captured it (URL, attacker IP, session);
  2. analyse it (static, YARA-X, sandbox);
  3. write report.json / report.md / bundle.json under the reports directory;
  4. drop the STIX bundle in the outbox the OpenCTI connector imports from;
  5. add the hash to the Wazuh CDB list;
  6. announce it on Discord through Herald.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import shlex
import subprocess
import time
import urllib.request
from pathlib import Path

from specimen import analyzer, stix, wazuh

log = logging.getLogger("specimen")


def captures_from_events(event_log: Path) -> dict[str, dict]:
    """sha256 -> how ShadowPot captured it, from the honeypot's JSON event log."""
    captures: dict[str, dict] = {}
    if not event_log.exists():
        return captures
    with event_log.open(encoding="utf-8", errors="replace") as handle:
        for line in handle:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            for item in (event.get("extra") or {}).get("captured_files") or []:
                sha = item.get("sha256")
                if not sha or sha in captures:
                    continue
                url = item.get("url", "")
                captures[sha] = {
                    "url": url,
                    "filename": url.rstrip("/").rsplit("/", 1)[-1] or None,
                    "src_ip": (event.get("source") or {}).get("ip"),
                    "session_id": event.get("session_id"),
                    "first_seen": event.get("timestamp"),
                    "command": (event.get("command") or "")[:500],
                }
    return captures


class Pipeline:
    def __init__(
        self,
        quarantine: Path,
        reports: Path,
        event_log: Path | None = None,
        outbox: Path | None = None,
        wazuh_list: Path | None = None,
        herald_url: str = "",
        detonate: bool = True,
        seconds: int = 30,
        wazuh_reload: str = "",
    ):
        self.quarantine = quarantine
        self.reports = reports
        self.event_log = event_log
        self.outbox = outbox
        self.wazuh_list = wazuh_list
        self.herald_url = herald_url
        self.detonate = detonate
        self.seconds = seconds
        # Wazuh loads CDB lists at start-up, so a changed list needs a reload command,
        # e.g. "docker exec <manager> /var/ossec/bin/wazuh-control restart". Run once per batch.
        self.wazuh_reload = wazuh_reload
        self._list_changed = False

    def pending(self) -> list[Path]:
        samples = sorted(self.quarantine.glob("payload_*.quarantine"), key=lambda p: p.stat().st_mtime)
        return [p for p in samples if not (self.reports / p.stem.removeprefix("payload_")).exists()]

    def run_once(self) -> list[dict]:
        pending = self.pending()
        if not pending:
            return []
        captures = captures_from_events(self.event_log) if self.event_log else {}
        done = []
        for sample in pending:
            try:
                done.append(self.process(sample, captures))
            except Exception:
                log.exception("analysis of %s failed", sample.name)
        if self._list_changed and self.wazuh_reload:
            result = subprocess.run(shlex.split(self.wazuh_reload), capture_output=True, text=True, check=False)
            if result.returncode != 0:
                log.warning("wazuh reload failed: %s", result.stderr.strip()[-300:])
            else:
                log.info("wazuh reloaded with the updated hash list")
        self._list_changed = False
        return done

    def process(self, sample: Path, captures: dict[str, dict]) -> dict:
        prefix = sample.stem.removeprefix("payload_")
        data_sha = hashlib.sha256(sample.read_bytes()).hexdigest()
        source = captures.get(data_sha, {})
        log.info("analysing %s (%s)", sample.name, source.get("url", "no capture event"))
        report = analyzer.analyse_file(sample, detonate=self.detonate, seconds=self.seconds, source=source)

        out = self.reports / prefix
        out.mkdir(parents=True, exist_ok=True)
        trace = (report.get("detonation") or {}).pop("trace", "")
        host_trace = (report.get("detonation") or {}).pop("host_trace", "")
        (out / "trace.log").write_text(trace + ("\n# host-side\n" + host_trace if host_trace else ""))
        (out / "report.json").write_text(json.dumps(report, indent=2))
        (out / "report.md").write_text(analyzer.markdown(report))
        bundle = stix.build_bundle(report, score=max(report["score"], 50)).serialize(pretty=True)
        (out / "bundle.json").write_text(bundle)

        if self.outbox:
            self.outbox.mkdir(parents=True, exist_ok=True)
            tmp = self.outbox / f".{data_sha}.json.tmp"
            tmp.write_text(bundle)
            os.replace(tmp, self.outbox / f"{data_sha}.json")
        if self.wazuh_list and report["verdict"] != "unknown":
            self._list_changed |= wazuh.update_list(self.wazuh_list, data_sha, stix.malware_name(report))
        self.announce(report)
        log.info("%s: %s", prefix, report["summary"])
        return report

    def announce(self, report: dict):
        if not self.herald_url:
            return
        s = report["static"]
        fields = {
            "Verdict": f"{report['verdict']} ({report['score']})",
            "SHA-256": f"`{s['sha256'][:32]}…`",
            "Type": f"{s['elf']['arch']} ELF" if s.get("elf") else s["file_type"],
        }
        if report["source"].get("src_ip"):
            fields["Delivered by"] = f"`{report['source']['src_ip']}`"
        beh = report.get("behavior") or {}
        if beh.get("network"):
            fields["C2"] = ", ".join(f"`{n['ip']}:{n['port']}`" for n in beh["network"][:3])
        payload = {
            "channel": "orange-soapstone",
            "title": f"A new specimen: {stix.malware_name(report)}",
            "description": report["summary"][:1500],
            "fields": fields,
        }
        request = urllib.request.Request(
            self.herald_url,
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            urllib.request.urlopen(request, timeout=10).close()
        except OSError as error:
            log.warning("herald unreachable: %s", error)

    def watch(self, interval: int = 60):
        log.info("watching %s every %ss", self.quarantine, interval)
        while True:
            self.run_once()
            time.sleep(interval)
