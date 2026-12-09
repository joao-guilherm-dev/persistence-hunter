"""Allowlist para silenciar o que você já validou no seu ambiente.

Formato (JSON):
{
  "uids": ["3f1a9c0b2d4e5f60"],
  "rules": [
    {"source": "service", "name": "^VendorAgent$"},
    {"command": "(?i)\\\\Program Files\\\\Vendor Tools\\\\"}
  ]
}
Uma regra casa quando TODOS os campos informados casam (regex).
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import List

from .models import Entry

FIELDS = ("source", "location", "name", "command")


class Allowlist:
    def __init__(self, uids=None, rules=None):
        self.uids = set(uids or [])
        self.rules = [{k: re.compile(v) for k, v in r.items() if k in FIELDS} for r in (rules or [])]

    @classmethod
    def load(cls, path: str) -> "Allowlist":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(data.get("uids"), data.get("rules"))

    def matches(self, entry: Entry) -> bool:
        if entry.uid in self.uids:
            return True
        for rule in self.rules:
            if rule and all(rx.search(getattr(entry, f)) for f, rx in rule.items()):
                return True
        return False

    def filter(self, entries: List[Entry]) -> List[Entry]:
        return [e for e in entries if not self.matches(e)]
