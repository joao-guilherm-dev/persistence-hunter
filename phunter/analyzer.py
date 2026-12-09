"""Motor de heurísticas: dá uma nota de risco (0-100) para cada entrada.

Cada regra soma pontos e deixa um motivo legível. A ideia é explicar *por que*
algo é suspeito, não só dizer que é.
"""
from __future__ import annotations

import base64
import binascii
import math
import re
from collections import Counter
from typing import Callable, Iterable, List, Optional, Tuple

from .models import SOURCES, Entry, Finding
from . import pathutils as pu

# --- Conhecimento de domínio ------------------------------------------------

SYSTEM_DIRS = ("c:\\windows\\system32", "c:\\windows\\syswow64", "c:\\windows")

# Binários do sistema que malware adora imitar (T1036.005).
PROTECTED_NAMES = {
    "svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe",
    "smss.exe", "explorer.exe", "spoolsv.exe", "taskhostw.exe", "dllhost.exe",
    "conhost.exe", "wininit.exe", "rundll32.exe", "userinit.exe",
}

# LOLBins: binários legítimos usados para executar código malicioso.
LOLBINS = {
    "powershell.exe": (15, "T1059.001"),
    "pwsh.exe": (15, "T1059.001"),
    "mshta.exe": (25, "T1218.005"),
    "wscript.exe": (20, "T1059.005"),
    "cscript.exe": (20, "T1059.005"),
    "regsvr32.exe": (20, "T1218.010"),
    "rundll32.exe": (10, "T1218.011"),
    "certutil.exe": (25, "T1105"),
    "bitsadmin.exe": (20, "T1197"),
    "msbuild.exe": (20, "T1127.001"),
    "installutil.exe": (20, "T1218.004"),
    "forfiles.exe": (15, "T1202"),
    "cmd.exe": (5, "T1059.003"),
}

ACCESSIBILITY_BINS = {
    "sethc.exe", "utilman.exe", "osk.exe", "narrator.exe",
    "magnify.exe", "displayswitch.exe", "atbroker.exe",
}

USER_WRITABLE = [
    (re.compile(r"\\appdata\\"), 25, "AppData do usuário"),
    (re.compile(r"\\temp\\|\\tmp\\"), 30, "pasta temporária"),
    (re.compile(r"^c:\\users\\public\\"), 30, "C:\\Users\\Public"),
    (re.compile(r"\\downloads\\"), 25, "Downloads"),
    (re.compile(r"\$recycle\.bin"), 40, "Lixeira"),
    (re.compile(r"^c:\\perflogs\\"), 30, "C:\\PerfLogs"),
    (re.compile(r"^c:\\programdata\\"), 10, "ProgramData"),
]

SCRIPT_EXT = {".vbs", ".vbe", ".js", ".jse", ".hta", ".wsf", ".ps1", ".bat", ".cmd"}

RE_ENCODED = re.compile(r"(?i)(?:^|\s)[-/]e[a-z]*\s+([A-Za-z0-9+/]{20,}={0,2})")
RE_HIDDEN = re.compile(r"(?i)[-/]w[a-z]*\s+(?:hidden|1)\b")
RE_BYPASS = re.compile(r"(?i)[-/](?:ep|ex[a-z]*)\s+bypass\b")
RE_CRADLE = re.compile(
    r"(?i)(downloadstring|downloadfile|downloaddata|invoke-webrequest|\biwr\b|"
    r"invoke-restmethod|\birm\b|net\.webclient|start-bitstransfer|\biex\b|"
    r"invoke-expression|frombase64string|urlcache)"
)
RE_SQUIBLYDOO = re.compile(r"(?i)/i:\s*https?://|scrobj\.dll")
RE_URL = re.compile(r"(?i)\bhttps?://[^\s\"']+")
RE_DOUBLE_EXT = re.compile(
    r"(?i)\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|txt|zip|rar)\.(exe|scr|com|bat|cmd|vbs|js|hta)$"
)

Rule = Callable[[Entry, "Context"], None]


class Context:
    """Acumula pontos, motivos e técnicas durante a análise de uma entrada."""

    def __init__(self, entry: Entry):
        self.entry = entry
        self.score = 0
        self.reasons: List[str] = []
        self.mitre: List[str] = [SOURCES.get(entry.source, "")]
        self.image = pu.extract_image(entry.command) if entry.command else None
        self.paths = pu.paths_in_command(entry.command) if entry.command else []
        if self.image and pu.normalize(self.image) not in {pu.normalize(p) for p in self.paths}:
            self.paths.insert(0, self.image)
        self.decoded: Optional[str] = None

    def add(self, points: int, reason: str, technique: Optional[str] = None) -> None:
        self.score += points
        self.reasons.append(f"[+{points}] {reason}")
        if technique and technique not in self.mitre:
            self.mitre.append(technique)


# --- Regras -----------------------------------------------------------------

def rule_user_writable(entry: Entry, ctx: Context) -> None:
    best: Optional[Tuple[int, str, str]] = None
    for path in ctx.paths:
        norm = pu.normalize(path)
        for regex, points, label in USER_WRITABLE:
            if regex.search(norm) and (best is None or points > best[0]):
                best = (points, label, path)
    if best:
        points, label, path = best
        sig = entry.extra.get("signature") or {}
        # A assinatura é do executável principal; não vale para o payload que ele carrega.
        is_image = ctx.image is not None and pu.normalize(path) == pu.normalize(ctx.image)
        if is_image and (sig.get("status") or "").lower() == "valid" and sig.get("signer"):
            # Apps legítimos (OneDrive, Teams...) vivem no AppData, mas são assinados.
            points = max(points // 3, 1)
            label += f", mas assinado por {_signer_cn(sig['signer'])}"
        ctx.add(points, f"Executa a partir de local gravável pelo usuário ({label}): {path}")


def rule_masquerading(entry: Entry, ctx: Context) -> None:
    for path in ctx.paths:
        name = pu.basename(path)
        folder = pu.dirname(path)
        if name in PROTECTED_NAMES and folder and folder not in SYSTEM_DIRS:
            ctx.add(45, f"'{name}' fora da pasta do sistema ({folder}) — possível disfarce",
                    "T1036.005")
            return


def rule_lolbin(entry: Entry, ctx: Context) -> None:
    if not ctx.image:
        return
    name = pu.basename(ctx.image)
    if name in LOLBINS:
        points, technique = LOLBINS[name]
        ctx.add(points, f"Usa LOLBin '{name}' para iniciar", technique)


def rule_encoded(entry: Entry, ctx: Context) -> None:
    match = RE_ENCODED.search(entry.command)
    if not match:
        return
    blob = match.group(1)
    try:
        decoded = base64.b64decode(blob + "=" * (-len(blob) % 4)).decode("utf-16-le")
        ctx.decoded = decoded
        preview = decoded.strip().replace("\n", " ")[:140]
        ctx.add(30, f"Comando PowerShell ofuscado em Base64. Decodificado: {preview}", "T1027")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        ctx.add(25, "Parâmetro parecido com comando codificado (não decodificou)", "T1027")


def rule_hidden_and_bypass(entry: Entry, ctx: Context) -> None:
    if RE_HIDDEN.search(entry.command):
        ctx.add(15, "Janela oculta (-WindowStyle Hidden)", "T1564.003")
    if RE_BYPASS.search(entry.command):
        ctx.add(10, "Ignora a política de execução (-ExecutionPolicy Bypass)")


def rule_download_cradle(entry: Entry, ctx: Context) -> None:
    text = entry.command + " " + (ctx.decoded or "")
    match = RE_CRADLE.search(text)
    if match:
        ctx.add(25, f"Padrão de download/execução remota: '{match.group(1)}'", "T1105")
    if RE_SQUIBLYDOO.search(text):
        ctx.add(30, "Técnica Squiblydoo (regsvr32 carregando scriptlet remoto)", "T1218.010")
    url = RE_URL.search(text)
    if url:
        ctx.add(10, f"URL na linha de comando: {url.group(0)[:100]}")


def rule_file_traits(entry: Entry, ctx: Context) -> None:
    for path in ctx.paths:
        name = pu.basename(path)
        if RE_DOUBLE_EXT.search(name):
            ctx.add(30, f"Extensão dupla enganosa: {name}", "T1036.007")
            break
    for path in ctx.paths:
        ext = "." + pu.basename(path).rsplit(".", 1)[-1] if "." in pu.basename(path) else ""
        if ext in SCRIPT_EXT:
            ctx.add(10, f"Persistência aponta para script ({ext})")
            break
    for path in ctx.paths:
        name = pu.basename(path)
        if pu.dirname(path) in SYSTEM_DIRS or name in LOLBINS or name in PROTECTED_NAMES:
            continue
        stem = pu.basename(path).rsplit(".", 1)[0]
        if looks_random(stem):
            ctx.add(10, f"Nome com aparência aleatória: {pu.basename(path)}")
            break


def rule_file_state(entry: Entry, ctx: Context) -> None:
    if entry.extra.get("exists") is False:
        ctx.add(10, "Arquivo referenciado não existe (órfão ou apagado após execução)")
    sig = entry.extra.get("signature") or {}
    status = (sig.get("status") or "").lower()
    if status == "notsigned":
        ctx.add(20, "Executável sem assinatura digital")
    elif status and status != "valid":
        ctx.add(35, f"Assinatura digital inválida ({sig.get('status')})", "T1553.002")


def rule_source_specific(entry: Entry, ctx: Context) -> None:
    src = entry.source
    if src == "wmi":
        ctx.add(30, "Assinatura WMI permanente com consumidor executável — raríssimo em uso legítimo")
    elif src == "ifeo":
        target = entry.name.lower()
        ctx.add(35, f"Debugger IFEO sequestra a execução de '{target}'")
        if target in ACCESSIBILITY_BINS:
            ctx.add(40, "Backdoor de acessibilidade (abre shell na tela de login)", "T1546.008")
    elif src == "winlogon":
        value = entry.name.lower()
        cmd = pu.normalize(entry.command).rstrip(",").strip()
        if value == "shell" and cmd not in ("explorer.exe", "c:\\windows\\explorer.exe"):
            ctx.add(60, f"Shell do Winlogon alterado: {entry.command}")
        elif value == "userinit" and cmd != "c:\\windows\\system32\\userinit.exe":
            ctx.add(60, f"Userinit do Winlogon alterado: {entry.command}")
    elif src == "service" and pu.is_unquoted_with_spaces(entry.command):
        ctx.add(15, "Caminho de serviço sem aspas com espaços (escalonamento de privilégio)",
                "T1574.009")


RULES: List[Rule] = [
    rule_user_writable,
    rule_masquerading,
    rule_lolbin,
    rule_encoded,
    rule_hidden_and_bypass,
    rule_download_cradle,
    rule_file_traits,
    rule_file_state,
    rule_source_specific,
]


# --- Helpers ----------------------------------------------------------------

def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    return -sum((c / len(text)) * math.log2(c / len(text)) for c in counts.values())


def looks_random(stem: str) -> bool:
    """Heurística simples para nomes gerados por malware (ex.: 'xk2qz9fhl')."""
    s = stem.lower()
    if len(s) < 7 or not s.isalnum():
        return False
    letters = [c for c in s if c.isalpha()]
    if not letters:
        return False
    vowel_ratio = sum(c in "aeiouy" for c in letters) / len(letters)
    has_digits = any(c.isdigit() for c in s)
    long_consonant_run = re.search(r"[bcdfghjklmnpqrstvwxz]{5,}", s) is not None
    return (vowel_ratio < 0.2 or long_consonant_run or
            (has_digits and len(s) >= 10 and shannon_entropy(s) > 3.3))


def _signer_cn(subject: str) -> str:
    match = re.search(r"CN=([^,]+)", subject or "")
    return match.group(1).strip() if match else (subject or "?")


def is_trusted_system(entry: Entry, ctx: Context) -> bool:
    """Binário em pasta do sistema, com assinatura válida e sem nada estranho."""
    if not ctx.image or pu.dirname(ctx.image) not in SYSTEM_DIRS:
        return False
    sig = entry.extra.get("signature") or {}
    return (sig.get("status") or "Valid").lower() == "valid"


# --- API pública ------------------------------------------------------------

def analyze_entry(entry: Entry, is_new: bool = False) -> Finding:
    ctx = Context(entry)
    for rule in RULES:
        rule(entry, ctx)

    if ctx.score == 0 and is_trusted_system(entry, ctx):
        ctx.reasons.append("Binário do sistema em local padrão")

    if is_new:
        ctx.add(20, "Entrada NOVA desde a última baseline")

    score = min(ctx.score, 100)
    return Finding(
        entry=entry,
        score=score,
        reasons=ctx.reasons,
        mitre=[t for t in ctx.mitre if t],
        image_path=ctx.image,
        is_new=is_new,
    )


def analyze(entries: Iterable[Entry], new_uids: Optional[set] = None) -> List[Finding]:
    new_uids = new_uids or set()
    findings = [analyze_entry(e, e.uid in new_uids) for e in entries]
    return sorted(findings, key=lambda f: (-f.score, f.entry.source, f.entry.name.lower()))
