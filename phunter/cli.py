"""Interface de linha de comando.

Exemplos:
  python -m phunter scan --demo --html relatorio.html
  python -m phunter baseline -o baseline.json
  python -m phunter scan --baseline baseline.json --verify-signatures --json achados.json

Código de saída: 0 = ok, 1 = erro, 2 = achados de severidade alta/crítica
(útil para agendar o scan e disparar alerta).
"""
from __future__ import annotations

import argparse
import ctypes
import platform
import sys
from typing import List, Tuple

from . import __version__, baseline as bl
from .allowlist import Allowlist
from .analyzer import analyze
from .models import SEVERITY_ORDER, Entry
from .report import print_console, write_html, write_json

BANNER = r"""
  ___            _    _                       _  _          _
 | _ \___ _ _ __(_)__| |_ ___ _ _  __ ___    | || |_  _ _ _| |_ ___ _ _
 |  _/ -_) '_(_-< (_-<  _/ -_) ' \/ _/ -_)   | __ | || | ' \  _/ -_) '_|
 |_| \___|_| /__/_/__/\__\___|_||_\__\___|   |_||_|\_,_|_||_\__\___|_|
"""


def _is_admin() -> bool:
    if platform.system() != "Windows":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except Exception:
        return False


def _gather(args) -> Tuple[List[Entry], List[str]]:
    if args.demo:
        from .demo import demo_entries
        print("[*] Modo demo: usando máquina simulada")
        return demo_entries(), []
    from .collectors import collect_all
    if not _is_admin():
        print("[!] Rodando sem privilégio de administrador: parte dos dados pode ficar de fora.")
    print("[*] Coletando pontos de persistência...")
    return collect_all(verify_signatures=args.verify_signatures)


def cmd_scan(args) -> int:
    entries, errors = _gather(args)
    if args.allowlist:
        before = len(entries)
        entries = Allowlist.load(args.allowlist).filter(entries)
        print(f"[*] Allowlist removeu {before - len(entries)} entradas")

    new_uids, removed = set(), []
    if args.baseline:
        diff = bl.compare(entries, bl.load(args.baseline))
        new_uids, removed = diff.new_uids, diff.removed
        print(f"[*] Baseline: {len(new_uids)} novas, {len(removed)} removidas")

    findings = analyze(entries, new_uids)
    print_console(findings, removed, args.min_severity)

    if args.json:
        write_json(findings, removed, args.json)
        print(f"[+] JSON salvo em {args.json}")
    if args.html:
        write_html(findings, removed, args.html, demo=args.demo)
        print(f"[+] Relatório HTML salvo em {args.html}")
    for err in errors:
        print(f"[!] {err}", file=sys.stderr)

    return 2 if any(f.severity in ("alta", "critica") for f in findings) else 0


def cmd_baseline(args) -> int:
    entries, _ = _gather(args)
    bl.save(entries, args.output)
    print(f"[+] Baseline com {len(entries)} entradas salva em {args.output}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="phunter", description="Caçador de persistência no Windows")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--demo", action="store_true", help="usa dados simulados (roda em qualquer SO)")
    common.add_argument("--verify-signatures", action="store_true",
                        help="verifica assinatura Authenticode (mais lento)")

    s = sub.add_parser("scan", parents=[common], help="procura e pontua persistências")
    s.add_argument("--baseline", help="compara com uma baseline salva")
    s.add_argument("--allowlist", help="JSON com entradas já validadas")
    s.add_argument("--json", help="salva achados em JSON")
    s.add_argument("--html", help="salva relatório HTML")
    s.add_argument("--min-severity", choices=SEVERITY_ORDER, default="baixa",
                   help="severidade mínima exibida no terminal (padrão: baixa)")
    s.set_defaults(func=cmd_scan)

    b = sub.add_parser("baseline", parents=[common], help="salva o estado atual como referência")
    b.add_argument("-o", "--output", default="baseline.json")
    b.set_defaults(func=cmd_baseline)
    return p


def _force_utf8() -> None:
    """Console do Windows usa cp1252/cp850 por padrão e embaralha os acentos."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except (AttributeError, ValueError):
            pass


def main(argv=None) -> int:
    _force_utf8()
    print(BANNER)
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (RuntimeError, ValueError, OSError) as exc:
        print(f"[x] Erro: {exc}", file=sys.stderr)
        return 1
