"""Baseline: tira uma "foto" das persistências e depois mostra o que mudou."""
from __future__ import annotations

import json
import platform
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Set

from .models import Entry


@dataclass
class BaselineDiff:
    new_uids: Set[str]
    removed: List[Entry]


def save(entries: List[Entry], path: str) -> None:
    data = {
        "tool": "persistence-hunter",
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "host": platform.node(),
        "entries": [e.to_dict() for e in entries],
    }
    Path(path).write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")


def load(path: str) -> List[Entry]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if data.get("tool") != "persistence-hunter":
        raise ValueError(f"{path} não parece uma baseline do persistence-hunter")
    return [Entry.from_dict(e) for e in data.get("entries", [])]


def compare(current: List[Entry], baseline: List[Entry]) -> BaselineDiff:
    base_uids = {e.uid for e in baseline}
    current_uids = {e.uid for e in current}
    return BaselineDiff(
        new_uids=current_uids - base_uids,
        removed=[e for e in baseline if e.uid not in current_uids],
    )
