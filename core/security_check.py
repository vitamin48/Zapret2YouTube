from __future__ import annotations

import json
import logging
import os
import subprocess
import winreg
from dataclasses import dataclass
from pathlib import Path

from config.settings import APP_DIR

logger = logging.getLogger(__name__)

SAC_REG_PATH = r"SYSTEM\CurrentControlSet\Control\CI\Policy"
SAC_REG_VALUE = "VerifiedAndReputablePolicyState"


@dataclass
class SecurityStatus:
    sac_state: int | None  # 0=Off, 1=Enforced, 2=Evaluation, None=Unknown
    sac_label: str
    defender_enabled: bool | None
    defender_realtime: bool | None
    app_dir_excluded: bool | None

    @property
    def sac_blocking(self) -> bool:
        return self.sac_state == 1


def _read_sac_state() -> tuple[int | None, str]:
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, SAC_REG_PATH, 0, winreg.KEY_READ) as key:
            val, _ = winreg.QueryValueEx(key, SAC_REG_VALUE)
            state = int(val)
    except FileNotFoundError:
        return None, "Не применимо / не найдено"
    except Exception as exc:
        logger.debug("Failed to read SAC registry key: %s", exc)
        return None, "Не удалось определить"

    if state == 0:
        return 0, "ВЫКЛЮЧЕН (OK)"
    if state == 1:
        return 1, "ВКЛЮЧЁН (БУДЕТ БЛОКИРОВАТЬ winws2.exe и deno.exe!)"
    if state == 2:
        return 2, "РЕЖИМ ОЦЕНКИ (Evaluation)"
    return state, f"Неизвестный код ({state})"


def _read_defender_status(target_dir: Path) -> tuple[bool | None, bool | None, bool | None]:
    ps_script = (
        "$ErrorActionPreference='SilentlyContinue';"
        "$st = Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled;"
        "$ex = (Get-MpPreference).ExclusionPath;"
        "@{st=$st; ex=@($ex)} | ConvertTo-Json -Compress"
    )
    try:
        res = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command", ps_script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=8,
        )
        if res.returncode != 0 or not res.stdout.strip():
            return None, None, None

        data = json.loads(res.stdout.strip())
        st = data.get("st") or {}
        av_enabled = st.get("AntivirusEnabled")
        rt_enabled = st.get("RealTimeProtectionEnabled")

        exclusions = data.get("ex") or []
        if isinstance(exclusions, str):
            exclusions = [exclusions]

        target_norm = str(target_dir.resolve()).lower().rstrip("\\/")
        excluded = False
        for item in exclusions:
            if not item:
                continue
            item_norm = str(item).lower().rstrip("\\/")
            if target_norm == item_norm or target_norm.startswith(item_norm + "\\"):
                excluded = True
                break

        return av_enabled, rt_enabled, excluded
    except Exception as exc:
        logger.debug("Failed to query Defender preferences: %s", exc)
        return None, None, None


def get_security_status() -> SecurityStatus:
    sac_state, sac_label = _read_sac_state()
    av_enabled, rt_enabled, excluded = _read_defender_status(APP_DIR)
    status = SecurityStatus(
        sac_state=sac_state,
        sac_label=sac_label,
        defender_enabled=av_enabled,
        defender_realtime=rt_enabled,
        app_dir_excluded=excluded,
    )
    logger.info("Security check: %s", status)
    return status


def add_defender_exclusion(target_dir: Path = APP_DIR) -> tuple[bool, str]:
    target_dir.mkdir(parents=True, exist_ok=True)
    escaped = str(target_dir.resolve()).replace("'", "''")
    ps_cmd = f"Add-MpPreference -ExclusionPath '{escaped}'"
    try:
        res = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
        if res.returncode == 0:
            logger.info("Added Defender exclusion: %s", target_dir)
            return True, f"Папка добавлена в исключения Защитника Windows: {target_dir}"
        err = res.stderr.strip() or res.stdout.strip()
        logger.warning("Add-MpPreference failed: %s", err)
        return False, f"Не удалось добавить исключение: {err}"
    except Exception as exc:
        logger.exception("Add-MpPreference exception: %s", exc)
        return False, f"Ошибка добавления исключения: {exc}"


def remove_defender_exclusion(target_dir: Path = APP_DIR) -> tuple[bool, str]:
    escaped = str(target_dir.resolve()).replace("'", "''")
    ps_cmd = f"Remove-MpPreference -ExclusionPath '{escaped}' -ErrorAction SilentlyContinue"
    try:
        res = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
        if res.returncode == 0:
            logger.info("Removed Defender exclusion: %s", target_dir)
            return True, f"Исключение Защитника Windows для {target_dir} удалено."
        return False, res.stderr.strip() or res.stdout.strip()
    except Exception as exc:
        logger.debug("Remove-MpPreference exception: %s", exc)
        return False, str(exc)


def open_smart_app_control_settings() -> None:
    try:
        os.startfile("windowsdefender://appbrowser")
    except Exception:
        subprocess.Popen(["cmd.exe", "/c", "start", "", "windowsdefender://appbrowser"])
