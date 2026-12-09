"""Execução segura de PowerShell e leitura do resultado em JSON.

Dados vindos do sistema (nomes de arquivos, por exemplo) podem ter sido criados
por um atacante. Por isso eles NUNCA são concatenados no script: vão por
variável de ambiente em JSON, e o PowerShell lê com ConvertFrom-Json.
"""
from __future__ import annotations

import json
import os
import subprocess
from typing import Any, Dict, List, Optional

PREFIX = "[Console]::OutputEncoding = [Text.Encoding]::UTF8; $ErrorActionPreference = 'SilentlyContinue'; "


class PowerShellError(RuntimeError):
    pass


def run_powershell(script: str, data: Optional[Any] = None, timeout: int = 180) -> List[Dict[str, Any]]:
    env = os.environ.copy()
    if data is not None:
        env["PHUNTER_DATA"] = json.dumps(data)
    try:
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", PREFIX + script],
            capture_output=True,
            timeout=timeout,
            env=env,
        )
    except FileNotFoundError as exc:
        raise PowerShellError("powershell.exe não encontrado") from exc
    except subprocess.TimeoutExpired as exc:
        raise PowerShellError(f"PowerShell excedeu {timeout}s") from exc

    out = proc.stdout.decode("utf-8", errors="replace").strip()
    if not out:
        return []
    try:
        parsed = json.loads(out)
    except json.JSONDecodeError as exc:
        raise PowerShellError(f"Saída inválida do PowerShell: {out[:200]}") from exc
    if isinstance(parsed, dict):
        return [parsed]
    return parsed or []


def as_str(value: Any) -> str:
    """O PowerShell 5.1 às vezes serializa string como {"value": "..."}; normaliza."""
    if isinstance(value, dict):
        value = value.get("value", value.get("Value", ""))
    return "" if value is None else str(value)
