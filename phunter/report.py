"""Saídas: terminal colorido, JSON (para SIEM) e HTML autocontido.

Atenção: nomes e comandos vêm do sistema analisado e podem ter sido escritos por
um atacante. Tudo que vai para o HTML passa por html.escape() para evitar XSS
no próprio relatório.
"""
from __future__ import annotations

import html
import json
import os
import platform
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import List

from .models import SEVERITY_ORDER, Entry, Finding

COLORS = {"critica": "\033[95m", "alta": "\033[91m", "media": "\033[93m",
          "baixa": "\033[96m", "info": "\033[90m"}
RESET, BOLD = "\033[0m", "\033[1m"
LABELS = {"critica": "CRÍTICA", "alta": "ALTA", "media": "MÉDIA", "baixa": "BAIXA", "info": "INFO"}
SOURCE_LABELS = {"run_key": "Run Key", "startup_folder": "Inicializar", "scheduled_task": "Tarefa",
                 "service": "Serviço", "wmi": "WMI", "ifeo": "IFEO", "winlogon": "Winlogon"}


def _use_color() -> bool:
    if os.environ.get("NO_COLOR") or not sys.stdout.isatty():
        return False
    if platform.system() == "Windows":
        os.system("")  # ativa sequências ANSI no console do Windows
    return True


def print_console(findings: List[Finding], removed: List[Entry], min_severity: str = "baixa") -> None:
    color = _use_color()
    c = (lambda code, txt: f"{code}{txt}{RESET}") if color else (lambda code, txt: txt)
    threshold = SEVERITY_ORDER.index(min_severity)
    shown = [f for f in findings if SEVERITY_ORDER.index(f.severity) >= threshold]

    print()
    for f in shown:
        sev = f.severity
        tag = c(COLORS[sev] + BOLD, f"[{LABELS[sev]:^7}]")
        new = c(BOLD, " NOVO") if f.is_new else ""
        print(f"{tag} {f.score:>3}  {SOURCE_LABELS.get(f.entry.source, f.entry.source):<11} "
              f"{c(BOLD, f.entry.name)}{new}")
        print(f"           local:   {f.entry.location}")
        print(f"           comando: {f.entry.command[:160]}")
        for reason in f.reasons:
            print(f"             - {reason}")
        print(f"           MITRE:   {', '.join(f.mitre)}\n")

    if removed:
        print(c(BOLD, f"Removidas desde a baseline ({len(removed)}):"))
        for e in removed:
            print(f"  - {SOURCE_LABELS.get(e.source, e.source)}: {e.name} -> {e.command[:100]}")
        print()

    counts = Counter(f.severity for f in findings)
    resumo = "  ".join(c(COLORS[s], f"{LABELS[s]}: {counts.get(s, 0)}") for s in reversed(SEVERITY_ORDER))
    print(f"{c(BOLD, 'Resumo')} — {len(findings)} entradas analisadas | {resumo}")
    hidden = len(findings) - len(shown)
    if hidden:
        print(f"({hidden} entradas abaixo de '{min_severity}' ocultas; use --min-severity info para ver)")


def write_json(findings: List[Finding], removed: List[Entry], path: str) -> None:
    data = {
        "generated": datetime.now().isoformat(timespec="seconds"),
        "host": platform.node(),
        "findings": [f.to_dict() for f in findings],
        "removed_since_baseline": [e.to_dict() for e in removed],
    }
    Path(path).write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")


def write_html(findings: List[Finding], removed: List[Entry], path: str, demo: bool = False) -> None:
    e = html.escape
    counts = Counter(f.severity for f in findings)
    cards = "".join(
        f'<button class="card {s}" data-sev="{s}"><b>{counts.get(s, 0)}</b><span>{LABELS[s]}</span></button>'
        for s in reversed(SEVERITY_ORDER)
    )
    rows = []
    for f in findings:
        reasons = "".join(f"<li>{e(r)}</li>" for r in f.reasons) or "<li>Nenhum indicador</li>"
        mitre = " ".join(
            f'<a href="https://attack.mitre.org/techniques/{e(t.replace(".", "/"))}/" '
            f'target="_blank" rel="noopener noreferrer">{e(t)}</a>' for t in f.mitre)
        sha = f.entry.extra.get("sha256")
        sha_html = f"<div class='muted'>SHA-256: <code>{e(sha)}</code></div>" if sha else ""
        new = '<span class="new">NOVO</span>' if f.is_new else ""
        search_blob = e(f"{f.entry.name} {f.entry.command} {f.entry.location}".lower())
        rows.append(f"""
<tr class="row" data-sev="{f.severity}" data-q="{search_blob}">
  <td><span class="pill {f.severity}">{LABELS[f.severity]}</span></td>
  <td class="score">{f.score}</td>
  <td>{e(SOURCE_LABELS.get(f.entry.source, f.entry.source))}</td>
  <td><b>{e(f.entry.name)}</b> {new}<div class="muted">{e(f.entry.location)}</div></td>
  <td><details><summary><code>{e(f.entry.command[:90])}{'…' if len(f.entry.command) > 90 else ''}</code></summary>
    <code class="full">{e(f.entry.command)}</code>{sha_html}<ul>{reasons}</ul></details></td>
  <td class="mitre">{mitre}</td>
</tr>""")

    removed_html = ""
    if removed:
        items = "".join(f"<li><b>{e(r.name)}</b> ({e(SOURCE_LABELS.get(r.source, r.source))}) — "
                        f"<code>{e(r.command)}</code></li>" for r in removed)
        removed_html = f"<section><h2>Removidas desde a baseline</h2><ul>{items}</ul></section>"

    banner = '<div class="demo">MODO DEMO — dados simulados</div>' if demo else ""
    doc = f"""<!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Persistence Hunter — {e(platform.node())}</title>
<style>
:root{{--bg:#0d1117;--panel:#161b22;--line:#30363d;--txt:#e6edf3;--mut:#8b949e;
--critica:#d2a8ff;--alta:#ff7b72;--media:#e3b341;--baixa:#79c0ff;--info:#6e7681}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--txt);font:14px/1.5 Segoe UI,system-ui,sans-serif}}
header{{padding:24px 32px;border-bottom:1px solid var(--line)}}h1{{margin:0;font-size:22px}}
h1 span{{color:var(--alta)}}.muted{{color:var(--mut);font-size:12px}}main{{padding:24px 32px}}
.cards{{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:16px}}
.card{{background:var(--panel);border:1px solid var(--line);border-left:4px solid;border-radius:8px;padding:10px 18px;
color:var(--txt);cursor:pointer;min-width:110px;text-align:left;font:inherit}}.card b{{display:block;font-size:24px}}
.card.active{{outline:2px solid var(--txt)}}
{''.join(f'.card.{s}{{border-left-color:var(--{s})}}.pill.{s}{{background:var(--{s})}}' for s in SEVERITY_ORDER)}
input{{width:100%;max-width:420px;padding:8px 12px;background:var(--panel);border:1px solid var(--line);
border-radius:6px;color:var(--txt);margin-bottom:16px}}
table{{width:100%;border-collapse:collapse;background:var(--panel);border-radius:8px;overflow:hidden}}
th,td{{padding:10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}}
th{{color:var(--mut);font-weight:600;font-size:12px;text-transform:uppercase}}
.pill{{color:#0d1117;font-weight:700;font-size:11px;padding:2px 8px;border-radius:10px}}
.score{{font-weight:700;font-size:16px}}code{{font-family:Consolas,monospace;font-size:12px;word-break:break-all}}
.full{{display:block;background:#0d1117;padding:8px;border-radius:6px;margin:8px 0}}
summary{{cursor:pointer}}ul{{margin:6px 0;padding-left:18px}}.mitre a{{color:var(--baixa);display:block}}
.new{{background:var(--alta);color:#0d1117;font-size:10px;font-weight:700;padding:1px 6px;border-radius:4px}}
.demo{{background:var(--media);color:#0d1117;padding:6px 32px;font-weight:700}}
section{{margin-top:24px}}
</style></head><body>
{banner}
<header><h1>Persistence <span>Hunter</span></h1>
<div class="muted">Host: {e(platform.node())} · Gerado em {datetime.now():%d/%m/%Y %H:%M} · {len(findings)} entradas</div></header>
<main>
<div class="cards">{cards}</div>
<input id="q" type="search" placeholder="Filtrar por nome, comando ou caminho…">
<table><thead><tr><th>Severidade</th><th>Nota</th><th>Tipo</th><th>Entrada</th><th>Comando e motivos</th><th>MITRE</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>
{removed_html}
</main>
<script>
let sev=null;const q=document.getElementById('q');
function apply(){{const t=q.value.toLowerCase();document.querySelectorAll('.row').forEach(r=>{{
r.style.display=((!sev||r.dataset.sev===sev)&&r.dataset.q.includes(t))?'':'none'}})}}
document.querySelectorAll('.card').forEach(c=>c.onclick=()=>{{sev=sev===c.dataset.sev?null:c.dataset.sev;
document.querySelectorAll('.card').forEach(x=>x.classList.toggle('active',x.dataset.sev===sev));apply()}});
q.oninput=apply;
</script></body></html>"""
    Path(path).write_text(doc, encoding="utf-8")
