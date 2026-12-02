"""YARA-X scanning with the bundled rules plus any extra rule directories."""

from __future__ import annotations

from functools import lru_cache
from importlib import resources
from pathlib import Path

import yara_x


def _rule_sources(extra_dirs: tuple[str, ...]) -> list[tuple[str, str]]:
    sources = []
    bundled = resources.files("specimen").joinpath("rules")
    for entry in sorted(bundled.iterdir(), key=lambda e: e.name):
        if entry.name.endswith(".yar"):
            sources.append((entry.name, entry.read_text()))
    for directory in extra_dirs:
        for path in sorted(Path(directory).glob("*.yar")):
            sources.append((str(path), path.read_text()))
    return sources


@lru_cache(maxsize=4)
def compile_rules(extra_dirs: tuple[str, ...] = ()) -> yara_x.Rules:
    compiler = yara_x.Compiler()
    for origin, source in _rule_sources(extra_dirs):
        compiler.new_namespace(Path(origin).stem.replace("-", "_"))
        compiler.add_source(source, origin=origin)
    return compiler.build()


def scan(data: bytes, extra_dirs: tuple[str, ...] = ()) -> list[dict]:
    results = compile_rules(extra_dirs).scan(data)
    matches = []
    for rule in results.matching_rules:
        meta = dict(rule.metadata)
        matches.append(
            {
                "rule": rule.identifier,
                "namespace": rule.namespace,
                "family": meta.get("family"),
                "capability": meta.get("capability"),
                "description": meta.get("description", ""),
                "mitre": [t for t in str(meta.get("mitre", "")).split(",") if t],
                "strings": sorted({p.identifier for p in rule.patterns if p.matches}),
            }
        )
    return matches
