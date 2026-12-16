from __future__ import annotations

import logging
import os
import shutil
import subprocess
import sys
from pathlib import Path

from config.settings import APP_DIR, PROJECT_ROOT, ensure_app_dirs

logger = logging.getLogger(__name__)

SHORTCUT_NAME = "Zapret2YouTube.lnk"


def _get_shortcut_folders() -> dict[str, Path]:
    """Resolve real Desktop (including OneDrive redirection) and Start Menu Programs paths via Windows Shell."""
    ps_script = (
        "$ws = New-Object -ComObject WScript.Shell;"
        "Write-Output ('DESKTOP=' + $ws.SpecialFolders.Item('Desktop'));"
        "Write-Output ('STARTMENU=' + $ws.SpecialFolders.Item('Programs'))"
    )
    desktop = Path.home() / "Desktop"
    start_menu = Path(os.environ.get("APPDATA",
                                     str(Path.home() / "AppData" / "Roaming"))) / "Microsoft" / "Windows" / "Start Menu" / "Programs"

    try:
        res = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command", ps_script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=6,
        )
        for line in res.stdout.splitlines():
            if line.startswith("DESKTOP="):
                val = line.split("=", 1)[1].strip()
                if val:
                    desktop = Path(val)
            elif line.startswith("STARTMENU="):
                val = line.split("=", 1)[1].strip()
                if val:
                    start_menu = Path(val)
    except Exception as exc:
        logger.debug("Failed to query WScript.Shell SpecialFolders: %s", exc)

    return {"desktop": desktop, "start_menu": start_menu}


def get_shortcut_paths() -> list[Path]:
    folders = _get_shortcut_folders()
    return [
        folders["desktop"] / SHORTCUT_NAME,
        folders["start_menu"] / SHORTCUT_NAME,
    ]


def has_shortcuts() -> bool:
    return any(p.exists() for p in get_shortcut_paths())


def _resolve_icon_location() -> str:
    """Use assets/icon.ico if available (copied to APP_DIR), otherwise fallback to Windows network icon."""
    ensure_app_dirs()
    repo_icon = PROJECT_ROOT / "assets" / "icon.ico"
    runtime_icon = APP_DIR / "icon.ico"

    if repo_icon.exists():
        try:
            shutil.copy2(repo_icon, runtime_icon)
            return f"{runtime_icon},0"
        except Exception:
            return f"{repo_icon},0"

    if runtime_icon.exists():
        return f"{runtime_icon},0"

    sys_root = os.environ.get("SystemRoot", r"C:\Windows")
    return f"{sys_root}\\System32\\shell32.dll,13"


def _set_run_as_admin_flag(lnk_path: Path) -> None:
    """Enable 'Run as administrator' bit (SLDF_RUNAS_USER = 0x20 at offset 0x15) in MS-SHLLINK header."""
    data = bytearray(lnk_path.read_bytes())
    if len(data) > 0x15:
        data[0x15] = data[0x15] | 0x20
        lnk_path.write_bytes(bytes(data))


def create_shortcuts() -> tuple[bool, list[str]]:
    """
    Create Desktop & Start Menu shortcuts with RunAsAdministrator flag.
    Uses hybrid launcher (APP_DIR/launcher.ps1) if installed via install.ps1, else local python + main.py.
    """
    ensure_app_dirs()
    launcher_ps1 = APP_DIR / "launcher.ps1"
    repo_install_ps1 = PROJECT_ROOT / "install.ps1"

    if not launcher_ps1.exists() and repo_install_ps1.exists():
        try:
            shutil.copy2(repo_install_ps1, launcher_ps1)
        except Exception:
            pass

    if launcher_ps1.exists():
        target_path = f"{os.environ.get('SystemRoot', r'C:\Windows')}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
        arguments = f'-NoProfile -ExecutionPolicy Bypass -File "{launcher_ps1}"'
        working_dir = str(APP_DIR)
        mode_desc = "гибридный лаунчер (автообновление с GitHub + оффлайн-запуск)"
    else:
        target_path = str(Path(sys.executable).resolve())
        arguments = f'"{PROJECT_ROOT / "main.py"}"'
        working_dir = str(PROJECT_ROOT)
        mode_desc = "локальный запуск Python"

    icon_loc = _resolve_icon_location()
    paths = get_shortcut_paths()
    messages: list[str] = []
    all_ok = True

    for lnk_path in paths:
        lnk_path.parent.mkdir(parents=True, exist_ok=True)
        ps_create = (
            "$ws = New-Object -ComObject WScript.Shell;"
            f"$sc = $ws.CreateShortcut('{str(lnk_path).replace(chr(39), chr(39) * 2)}');"
            f"$sc.TargetPath = '{target_path.replace(chr(39), chr(39) * 2)}';"
            f"$sc.Arguments = '{arguments.replace(chr(39), chr(39) * 2)}';"
            f"$sc.WorkingDirectory = '{working_dir.replace(chr(39), chr(39) * 2)}';"
            f"$sc.IconLocation = '{icon_loc.replace(chr(39), chr(39) * 2)}';"
            "$sc.Description = 'Zapret2YouTube — запуск и диагностика обхода YouTube';"
            "$sc.Save()"
        )
        try:
            res = subprocess.run(
                ["powershell.exe", "-NoProfile", "-Command", ps_create],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=8,
            )
            if res.returncode != 0 or not lnk_path.exists():
                raise RuntimeError(res.stderr.strip() or res.stdout.strip() or "Shortcut file not created")
            _set_run_as_admin_flag(lnk_path)
            messages.append(f"Создан ярлык ({mode_desc}): {lnk_path}")
            logger.info("Created elevated shortcut: %s -> %s %s", lnk_path, target_path, arguments)
        except Exception as exc:
            all_ok = False
            logger.exception("Failed to create shortcut %s: %s", lnk_path, exc)
            messages.append(f"Не удалось создать ярлык {lnk_path}: {exc}")

    return all_ok, messages


def remove_shortcuts() -> list[str]:
    removed: list[str] = []
    for lnk_path in get_shortcut_paths():
        if lnk_path.exists():
            try:
                lnk_path.unlink()
                removed.append(f"Удалён ярлык: {lnk_path}")
                logger.info("Removed shortcut: %s", lnk_path)
            except Exception as exc:
                removed.append(f"Не удалось удалить ярлык {lnk_path}: {exc}")
    return removed
