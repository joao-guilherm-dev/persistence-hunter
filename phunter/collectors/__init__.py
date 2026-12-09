"""Orquestra os coletores. Cada um é isolado: se um falhar, os outros seguem."""
from __future__ import annotations

import platform
from typing import Callable, Dict, List, Tuple

from ..models import Entry

Collector = Callable[[], List[Entry]]


def _collectors() -> Dict[str, Collector]:
    from . import registry, system
    return {
        "registro (Run/Winlogon/IFEO)": registry.collect,
        "pastas de Inicializar": system.collect_startup,
        "tarefas agendadas": system.collect_tasks,
        "serviços": system.collect_services,
        "assinaturas WMI": system.collect_wmi,
    }


def collect_all(verify_signatures: bool = False, verbose: bool = True) -> Tuple[List[Entry], List[str]]:
    if platform.system() != "Windows":
        raise RuntimeError("A coleta real só roda no Windows. Use --demo para testar em outro SO.")

    from .enrich import enrich

    entries: List[Entry] = []
    errors: List[str] = []
    for label, fn in _collectors().items():
        try:
            found = fn()
            entries.extend(found)
            if verbose:
                print(f"  [+] {label}: {len(found)} entradas")
        except Exception as exc:  # um coletor quebrado não derruba o scan
            errors.append(f"{label}: {exc}")
            if verbose:
                print(f"  [!] {label}: falhou ({exc})")
    enrich(entries, verify_signatures=verify_signatures)
    return entries, errors
