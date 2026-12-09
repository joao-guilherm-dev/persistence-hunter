"""Utilitários para lidar com caminhos e linhas de comando do Windows.

Usa ``ntpath`` para que a análise funcione igual em qualquer SO (inclusive
nos testes rodando em Linux no CI).
"""
from __future__ import annotations

import ntpath
import os
import re
from typing import List, Optional

_ENV_RE = re.compile(r"%([^%]+)%")

# Extensões que indicam algo executável/interpretável.
EXEC_EXT = r"exe|dll|bat|cmd|ps1|vbs|vbe|js|jse|hta|scr|com|lnk|wsf|cpl|msi|jar|sys"
_PATH_IN_CMD = re.compile(
    rf"(?i)(?:[a-z]:\\|\\\\)[^\"'<>|*?\r\n]*?\.(?:{EXEC_EXT})\b"
)
_FIRST_EXEC = re.compile(rf"(?i)^(.*?\.(?:{EXEC_EXT}))(?=\s|$|,)")


# Valores padrão para quando a análise roda fora do Windows (demo, testes, CI).
WINDOWS_DEFAULTS = {
    "windir": "C:\\Windows",
    "systemroot": "C:\\Windows",
    "systemdrive": "C:",
    "programfiles": "C:\\Program Files",
    "programfiles(x86)": "C:\\Program Files (x86)",
    "programdata": "C:\\ProgramData",
    "public": "C:\\Users\\Public",
}


def expand_env(value: str, env: Optional[dict] = None) -> str:
    """Expande variáveis no estilo %VAR% (sem diferenciar maiúsculas)."""
    env = env if env is not None else os.environ
    lower_env = dict(WINDOWS_DEFAULTS)
    lower_env.update({k.lower(): v for k, v in env.items()})

    def repl(match: "re.Match[str]") -> str:
        return lower_env.get(match.group(1).lower(), match.group(0))

    return _ENV_RE.sub(repl, value)


def normalize(path: str) -> str:
    """Normaliza para comparação: minúsculas, barras invertidas, sem prefixo NT."""
    p = path.strip().strip('"').replace("/", "\\")
    for prefix in ("\\??\\", "\\\\?\\"):
        if p.startswith(prefix):
            p = p[len(prefix):]
    if p.lower().startswith("\\systemroot\\"):
        p = "c:\\windows\\" + p[len("\\systemroot\\"):]
    return p.lower()


def extract_image(command: str) -> Optional[str]:
    """Descobre o executável principal de uma linha de comando."""
    cmd = expand_env(command.strip())
    if not cmd:
        return None
    if cmd.startswith('"'):
        end = cmd.find('"', 1)
        return cmd[1:end] if end > 0 else cmd[1:]
    match = _FIRST_EXEC.match(cmd)
    if match:
        return match.group(1)
    return cmd.split()[0]


def paths_in_command(command: str) -> List[str]:
    """Todos os caminhos de arquivos executáveis citados na linha de comando."""
    cmd = expand_env(command)
    found = [m.group(0).strip('"') for m in _PATH_IN_CMD.finditer(cmd)]
    seen, result = set(), []
    for p in found:
        key = normalize(p)
        if key not in seen:
            seen.add(key)
            result.append(p)
    return result


def basename(path: str) -> str:
    return ntpath.basename(normalize(path))


def dirname(path: str) -> str:
    return ntpath.dirname(normalize(path))


def is_unquoted_with_spaces(command: str) -> bool:
    """Caminho de serviço sem aspas com espaço antes do .exe (T1574.009)."""
    cmd = command.strip()
    if not cmd or cmd.startswith('"'):
        return False
    match = re.match(r"(?i)^(.*?\.exe)\b", cmd)
    if not match:
        return False
    image = match.group(1)
    return " " in image
