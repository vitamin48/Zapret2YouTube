from __future__ import annotations

import logging
import subprocess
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


@dataclass
class CompetitorReport:
    processes: list[tuple[int, str, str]] = field(default_factory=list)
    services: list[tuple[str, str]] = field(default_factory=list)
    windivert_busy_by_other: bool = False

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
    """Detect any competing DPI bypass processes, services, or occupied WinDivert drivers."""
    report = CompetitorReport()

    for proc in psutil.process_iter(["pid", "name", "exe"]):
        try:
            name = (proc.info.get("name") or "").lower()
            if name in COMPETING_PROCESS_NAMES:
                exe = proc.info.get("exe") or "<unknown>"
                report.processes.append((proc.info["pid"], proc.info["name"], exe))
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
        "Competitor check: processes=%s, services=%s, windivert_busy=%s",
        report.processes,
        report.services,
        report.windivert_busy_by_other,
    )
    return report
