"""Enriquecimento: existe no disco? qual o SHA-256? assinatura digital válida?"""
from __future__ import annotations

import hashlib
import os
from typing import Dict, List

from .. import pathutils as pu
from ..models import Entry
from ._ps import PowerShellError, as_str, run_powershell

MAX_HASH_BYTES = 200 * 1024 * 1024

SIG_SCRIPT = r"""
($env:PHUNTER_DATA | ConvertFrom-Json) | ForEach-Object {
  $p = [string]$_
  $s = Get-AuthenticodeSignature -LiteralPath $p
  [pscustomobject]@{ Path = $p; Status = [string]$s.Status
    Signer = if ($s.SignerCertificate) { $s.SignerCertificate.Subject } else { $null } }
} | ConvertTo-Json -Compress
"""


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _resolve(image: str) -> str:
    """Resolve nomes sem pasta (ex.: 'powershell.exe') via System32."""
    if "\\" in image or "/" in image:
        return pu.expand_env(image)
    system32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", image)
    return system32 if os.path.exists(system32) else image


def enrich(entries: List[Entry], verify_signatures: bool = False) -> None:
    images: Dict[str, List[Entry]] = {}
    for entry in entries:
        image = pu.extract_image(entry.command)
        if not image:
            continue
        resolved = _resolve(image)
        entry.extra["exists"] = os.path.isfile(resolved)
        if entry.extra["exists"]:
            images.setdefault(resolved, []).append(entry)
            try:
                if os.path.getsize(resolved) <= MAX_HASH_BYTES:
                    entry.extra["sha256"] = sha256_file(resolved)
            except OSError:
                pass

    if verify_signatures and images:
        try:
            for row in run_powershell(SIG_SCRIPT, data=list(images), timeout=600):
                for entry in images.get(as_str(row.get("Path")), []):
                    entry.extra["signature"] = {"status": as_str(row.get("Status")),
                                                "signer": as_str(row.get("Signer")) or None}
        except PowerShellError as exc:
            print(f"[!] Não foi possível verificar assinaturas: {exc}")
