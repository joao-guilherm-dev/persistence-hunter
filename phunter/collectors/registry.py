"""Coleta Run keys, Winlogon e IFEO direto do registro (módulo winreg)."""
from __future__ import annotations

from typing import List

from ..models import Entry

RUN_PATHS = [
    r"Software\Microsoft\Windows\CurrentVersion\Run",
    r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
    r"Software\Microsoft\Windows\CurrentVersion\RunOnceEx",
    r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
    r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
]
WINLOGON = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
IFEO = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"


def _values(winreg, hive, path):
    try:
        with winreg.OpenKey(hive, path) as key:
            i = 0
            while True:
                try:
                    name, value, _ = winreg.EnumValue(key, i)
                except OSError:
                    break
                yield name, value
                i += 1
    except OSError:
        return


def collect() -> List[Entry]:
    import winreg  # só existe no Windows

    hives = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER}
    entries: List[Entry] = []

    for hive_name, hive in hives.items():
        for path in RUN_PATHS:
            for name, value in _values(winreg, hive, path):
                if isinstance(value, str) and value.strip():
                    entries.append(Entry("run_key", f"{hive_name}\\{path}", name or "(Padrão)", value))

    for name, value in _values(winreg, winreg.HKEY_LOCAL_MACHINE, WINLOGON):
        if name.lower() in ("shell", "userinit") and isinstance(value, str):
            entries.append(Entry("winlogon", f"HKLM\\{WINLOGON}", name, value))

    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, IFEO) as root:
            i = 0
            while True:
                try:
                    sub = winreg.EnumKey(root, i)
                except OSError:
                    break
                i += 1
                for vname, value in _values(winreg, winreg.HKEY_LOCAL_MACHINE, f"{IFEO}\\{sub}"):
                    if vname.lower() == "debugger" and isinstance(value, str) and value.strip():
                        entries.append(Entry("ifeo", f"HKLM\\{IFEO}\\{sub}", sub, value))
    except OSError:
        pass

    return entries
