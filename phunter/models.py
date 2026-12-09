"""Modelos de dados: entradas de persistência coletadas e achados analisados."""
from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

# Fontes de persistência suportadas e a técnica MITRE ATT&CK principal de cada uma.
SOURCES: Dict[str, str] = {
    "run_key": "T1547.001",         # Registry Run Keys
    "startup_folder": "T1547.001",  # Startup Folder
    "scheduled_task": "T1053.005",  # Scheduled Task
    "service": "T1543.003",         # Windows Service
    "wmi": "T1546.003",             # WMI Event Subscription
    "ifeo": "T1546.012",            # Image File Execution Options Injection
    "winlogon": "T1547.004",        # Winlogon Helper DLL / Shell
}

SEVERITY_ORDER = ["info", "baixa", "media", "alta", "critica"]


def severity_for(score: int) -> str:
    if score >= 80:
        return "critica"
    if score >= 50:
        return "alta"
    if score >= 25:
        return "media"
    if score > 0:
        return "baixa"
    return "info"


@dataclass
class Entry:
    """Um ponto de persistência encontrado no sistema."""

    source: str
    location: str
    name: str
    command: str
    extra: Dict[str, Any] = field(default_factory=dict)

    @property
    def uid(self) -> str:
        """ID estável usado para comparar com a baseline."""
        raw = "|".join(
            [self.source, self.location.lower(), self.name.lower(), self.command.strip().lower()]
        )
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["uid"] = self.uid
        return data

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Entry":
        return cls(
            source=data["source"],
            location=data["location"],
            name=data["name"],
            command=data.get("command", ""),
            extra=data.get("extra", {}) or {},
        )


@dataclass
class Finding:
    """Resultado da análise de uma entrada."""

    entry: Entry
    score: int
    reasons: List[str]
    mitre: List[str]
    image_path: Optional[str] = None
    is_new: bool = False

    @property
    def severity(self) -> str:
        return severity_for(self.score)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "uid": self.entry.uid,
            "severity": self.severity,
            "score": self.score,
            "is_new": self.is_new,
            "source": self.entry.source,
            "location": self.entry.location,
            "name": self.entry.name,
            "command": self.entry.command,
            "image_path": self.image_path,
            "sha256": self.entry.extra.get("sha256"),
            "signature": self.entry.extra.get("signature"),
            "reasons": self.reasons,
            "mitre": self.mitre,
        }
