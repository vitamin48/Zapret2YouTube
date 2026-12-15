from __future__ import annotations

import logging
import subprocess
import time
from dataclasses import dataclass, field

import psutil

from config.settings import SERVICE_NAME

logger = logging.getLogger(__name__)

COMPETING_PROCESS_NAMES = {
    "winws.exe",
    "winws2.exe",
    "goodbyedpi.exe",
    "zapret.exe",
    "zapret2ui.exe",
    "byedpi.exe",
    "ciadpi.exe",
    "spoofdpi.exe",
}

COMPETING_SERVICE_KEYWORDS = (
    "zapret",
    "winws",
    "goodbyedpi",
    "byedpi",
)

VPN_PROCESS_NAMES = {
    "happ.exe",
    "v2rayn.exe",
    "nekoray.exe",
    "nekobox.exe",
    "amneziavpn.exe",
    "wireguard.exe",
    "openvpn.exe",
    "openvpn-gui.exe",
    "clash-verge.exe",
    "sing-box.exe",
    "xray.exe",
}


@dataclass
class CompetitorReport:
    processes: list[tuple[int, str, str]] = field(default_factory=list)
    services: list[tuple[str, str]] = field(default_factory=list)
    windivert_busy_by_other: bool = False
    vpn_processes: list[tuple[int, str]] = field(default_factory=list)

    @property
    def has_conflicts(self) -> bool:
        return bool(self.processes or self.services or self.windivert_busy_by_other)


def _query_service_state(service_name: str) -> str | None:
    try:
        res = subprocess.run(
            ["sc.exe", "query", service_name],
            capture_output=True,
            text=True,
            encoding="cp866",
            errors="replace",
            timeout=5,
        )
        if res.returncode != 0:
            return None
        for line in res.stdout.splitlines():
            if "STATE" in line or "СОСТОЯНИЕ" in line:
                return line.strip()
        return "EXISTS"
    except Exception as exc:
        logger.debug("sc query %s error: %s", service_name, exc)
        return None


def _list_running_services() -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    try:
        res = subprocess.run(
            ["sc.exe", "query", "type=", "service", "state=", "active"],
            capture_output=True,
            text=True,
            encoding="cp866",
            errors="replace",
            timeout=10,
        )
        current_name = ""
        for raw in res.stdout.splitlines():
            line = raw.strip()
            if line.startswith("SERVICE_NAME:") or line.startswith("ИМЯ_СЛУЖБЫ:"):
                current_name = line.split(":", 1)[1].strip()
            elif (line.startswith("DISPLAY_NAME:") or line.startswith("ВЫВОДИМОЕ_ИМЯ:")) and current_name:
                display = line.split(":", 1)[1].strip()
                low_name = current_name.lower()
                low_disp = display.lower()
                if low_name != SERVICE_NAME.lower():
                    if any(k in low_name or k in low_disp for k in COMPETING_SERVICE_KEYWORDS):
                        found.append((current_name, display))
                current_name = ""
    except Exception as exc:
        logger.exception("Failed to enumerate active services: %s", exc)
    return found


def check_competitors(own_winws2_running: bool = False) -> CompetitorReport:
    """Detect any competing DPI bypass processes/services, occupied WinDivert, and running VPN clients."""
    report = CompetitorReport()

    for proc in psutil.process_iter(["pid", "name", "exe"]):
        try:
            name_orig = proc.info.get("name") or ""
            name = name_orig.lower()
            if name in COMPETING_PROCESS_NAMES:
                exe = proc.info.get("exe") or "<unknown>"
                report.processes.append((proc.info["pid"], name_orig, exe))
            elif name in VPN_PROCESS_NAMES:
                report.vpn_processes.append((proc.info["pid"], name_orig))
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    report.services = _list_running_services()

    if not own_winws2_running and not report.processes:
        for drv in ("WinDivert", "WinDivert14"):
            state = _query_service_state(drv)
            if state and "RUNNING" in state.upper():
                report.windivert_busy_by_other = True
                logger.warning("Driver %s is currently RUNNING without our process: %s", drv, state)

    logger.info(
        "Competitor check: processes=%s, services=%s, windivert_busy=%s, vpn=%s",
        report.processes,
        report.services,
        report.windivert_busy_by_other,
        report.vpn_processes,
    )
    return report


def stop_competitors(report: CompetitorReport) -> list[str]:
    """Stop competing DPI bypass services/processes after explicit user confirmation."""
    actions: list[str] = []

    for svc_name, _ in report.services:
        try:
            res = subprocess.run(
                ["sc.exe", "stop", svc_name],
                capture_output=True,
                text=True,
                encoding="cp866",
                errors="replace",
                timeout=10,
            )
            if res.returncode == 0:
                actions.append(f"Служба '{svc_name}' остановлена.")
            else:
                actions.append(f"Служба '{svc_name}': {res.stdout.strip() or res.stderr.strip()}")
        except Exception as exc:
            actions.append(f"Не удалось остановить службу '{svc_name}': {exc}")

    time.sleep(0.4)

    for pid, name, _ in report.processes:
        try:
            proc = psutil.Process(pid)
            proc.terminate()
            try:
                proc.wait(timeout=3.0)
            except psutil.TimeoutExpired:
                proc.kill()
            actions.append(f"Процесс '{name}' (PID {pid}) завершён.")
        except psutil.NoSuchProcess:
            actions.append(f"Процесс '{name}' (PID {pid}) уже завершился.")
        except Exception as exc:
            actions.append(f"Не удалось завершить '{name}' (PID {pid}): {exc}")

    if report.windivert_busy_by_other or report.processes or report.services:
        for drv in ("WinDivert", "WinDivert14"):
            state = _query_service_state(drv)
            if state and "RUNNING" in state.upper():
                subprocess.run(["sc.exe", "stop", drv], capture_output=True, timeout=8)
                actions.append(f"Драйвер {drv} остановлен.")

    logger.info("Stopped competitors: %s", actions)
    return actions
