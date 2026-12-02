"""Command line: `specimen analyze FILE` and `specimen watch`."""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from pathlib import Path

from specimen import analyzer, stix, wazuh
from specimen.pipeline import Pipeline


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="specimen", description="Honeypot malware triage")
    sub = parser.add_subparsers(dest="command", required=True)

    a = sub.add_parser("analyze", help="analyse one file and print the report")
    a.add_argument("file")
    a.add_argument("--no-detonate", action="store_true", help="static analysis and YARA only")
    a.add_argument("--timeout", type=int, default=30, help="seconds the sample may run")
    a.add_argument("--format", choices=["markdown", "json", "stix"], default="markdown")
    a.add_argument("--rules", action="append", default=[], help="extra directory of .yar rules")

    w = sub.add_parser("watch", help="analyse new ShadowPot captures continuously")
    env = os.environ.get
    w.add_argument(
        "--quarantine", type=Path, default=env("SPECIMEN_QUARANTINE"), required=not env("SPECIMEN_QUARANTINE")
    )
    w.add_argument("--reports", type=Path, default=env("SPECIMEN_REPORTS"), required=not env("SPECIMEN_REPORTS"))
    w.add_argument("--events", type=Path, default=env("SPECIMEN_EVENTS"))
    w.add_argument("--outbox", type=Path, default=env("SPECIMEN_OUTBOX"))
    w.add_argument("--wazuh-list", type=Path, default=env("SPECIMEN_WAZUH_LIST"))
    w.add_argument("--herald-url", default=env("SPECIMEN_HERALD_URL", ""))
    w.add_argument("--interval", type=int, default=int(env("SPECIMEN_INTERVAL", "60")))
    w.add_argument("--timeout", type=int, default=int(env("SPECIMEN_TIMEOUT", "30")))
    w.add_argument(
        "--wazuh-reload", default=env("SPECIMEN_WAZUH_RELOAD", ""), help="command run after the hash list changes"
    )
    w.add_argument("--once", action="store_true", help="process the queue once and exit")

    sub.add_parser("wazuh-rule", help="print the Wazuh rule that consumes the hash list")

    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    if args.command == "analyze":
        report = analyzer.analyse_file(
            args.file, detonate=not args.no_detonate, seconds=args.timeout, rule_dirs=tuple(args.rules)
        )
        if args.format == "json":
            print(json.dumps(report, indent=2))
        elif args.format == "stix":
            print(stix.build_bundle(report).serialize(pretty=True))
        else:
            print(analyzer.markdown(report))
        return 0 if report["verdict"] == "unknown" else 1

    if args.command == "wazuh-rule":
        print(wazuh.RULE_XML, end="")
        return 0

    pipeline = Pipeline(
        args.quarantine,
        args.reports,
        args.events,
        args.outbox,
        args.wazuh_list,
        args.herald_url,
        seconds=args.timeout,
        wazuh_reload=args.wazuh_reload,
    )
    if args.once:
        pipeline.run_once()
        return 0
    pipeline.watch(args.interval)
    return 0


if __name__ == "__main__":
    sys.exit(main())
