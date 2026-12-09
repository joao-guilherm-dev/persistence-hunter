"""Coletores via PowerShell: Inicializar, Tarefas Agendadas, Serviços e WMI.

Usa objetos do PowerShell em vez de `schtasks /fo csv`, porque a saída do
schtasks vem com cabeçalhos traduzidos (pt-BR, en-US...) e quebra o parsing.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import List

from ..models import Entry
from ._ps import as_str, run_powershell

LNK_SCRIPT = r"""
$sh = New-Object -ComObject WScript.Shell
($env:PHUNTER_DATA | ConvertFrom-Json) | ForEach-Object {
  $p = [string]$_
  $l = $sh.CreateShortcut($p)
  [pscustomobject]@{ Path = $p; Target = $l.TargetPath; Args = $l.Arguments }
} | ConvertTo-Json -Compress
"""

TASKS_SCRIPT = r"""
Get-ScheduledTask | ForEach-Object {
  $t = $_
  foreach ($a in $t.Actions) {
    if ($a.Execute) {
      [pscustomobject]@{
        Name = $t.TaskName; Path = $t.TaskPath; State = [string]$t.State
        Author = $t.Author; Execute = $a.Execute; Arguments = $a.Arguments
      }
    }
  }
} | ConvertTo-Json -Compress
"""

SERVICES_SCRIPT = r"""
Get-CimInstance Win32_Service |
  Select-Object Name, DisplayName, PathName, StartMode, State, StartName |
  ConvertTo-Json -Compress
"""

WMI_SCRIPT = r"""
Get-CimInstance -Namespace root/subscription -ClassName __EventConsumer |
  Where-Object { $_.CimClass.CimClassName -in 'CommandLineEventConsumer','ActiveScriptEventConsumer' } |
  ForEach-Object {
    [pscustomobject]@{
      Name = $_.Name; Class = $_.CimClass.CimClassName
      Command = $_.CommandLineTemplate; Script = $_.ScriptText; ScriptFile = $_.ScriptFileName
    }
  } | ConvertTo-Json -Compress
"""


def collect_startup() -> List[Entry]:
    folders = []
    for var, sub in (("APPDATA", r"Microsoft\Windows\Start Menu\Programs\Startup"),
                     ("PROGRAMDATA", r"Microsoft\Windows\Start Menu\Programs\StartUp")):
        base = os.environ.get(var)
        if base:
            folders.append(Path(base) / sub)

    entries: List[Entry] = []
    lnks: List[str] = []
    for folder in folders:
        if not folder.is_dir():
            continue
        for item in folder.iterdir():
            if item.name.lower() == "desktop.ini" or not item.is_file():
                continue
            if item.suffix.lower() == ".lnk":
                lnks.append(str(item))
            else:
                entries.append(Entry("startup_folder", str(folder), item.name, f'"{item}"'))

    if lnks:
        for row in run_powershell(LNK_SCRIPT, data=lnks):
            lnk = as_str(row.get("Path"))
            target = as_str(row.get("Target"))
            args = as_str(row.get("Args"))
            cmd = f'"{target}" {args}'.strip() if target else lnk
            entries.append(Entry("startup_folder", str(Path(lnk).parent), Path(lnk).name,
                                 cmd, {"lnk": lnk}))
    return entries


def collect_tasks() -> List[Entry]:
    entries = []
    for row in run_powershell(TASKS_SCRIPT):
        execute = row.get("Execute") or ""
        args = row.get("Arguments") or ""
        cmd = (f'"{execute}"' if " " in execute and not execute.startswith('"') else execute)
        cmd = f"{cmd} {args}".strip()
        entries.append(Entry("scheduled_task", row.get("Path") or "\\", row.get("Name") or "?", cmd,
                             {"state": row.get("State"), "author": row.get("Author")}))
    return entries


def collect_services() -> List[Entry]:
    entries = []
    for row in run_powershell(SERVICES_SCRIPT):
        path = row.get("PathName") or ""
        if not path:
            continue
        entries.append(Entry("service", "HKLM\\SYSTEM\\CurrentControlSet\\Services",
                             row.get("Name") or "?", path,
                             {"display_name": row.get("DisplayName"), "start_mode": row.get("StartMode"),
                              "state": row.get("State"), "account": row.get("StartName")}))
    return entries


def collect_wmi() -> List[Entry]:
    entries = []
    for row in run_powershell(WMI_SCRIPT):
        cmd = row.get("Command") or row.get("ScriptFile") or (row.get("Script") or "")[:500]
        entries.append(Entry("wmi", f"root\\subscription\\{row.get('Class')}",
                             row.get("Name") or "?", cmd, {"class": row.get("Class")}))
    return entries
