from __future__ import annotations

import ctypes
import json
import logging
import os
import platform
import sys
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

APP_NAME = "yt-zapret2"
SERVICE_NAME = "yt-zapret2"
SERVICE_DISPLAY_NAME = "YouTube Zapret2 DPI Bypass"
SERVICE_DESCRIPTION = "Strict YouTube-only DPI bypass powered by bol-van/zapret2 (winws2)"

BUNDLE_REPO = "bol-van/zapret-win-bundle"
BUNDLE_COMMIT_API = f"https://api.github.com/repos/{BUNDLE_REPO}/commits/master"
BUNDLE_ZIP_URL = f"https://github.com/{BUNDLE_REPO}/archive/refs/heads/master.zip"

DENO_API_URL = "https://api.github.com/repos/denoland/deno/releases/latest"
DENO_ZIP_URL = "https://github.com/denoland/deno/releases/latest/download/deno-x86_64-pc-windows-msvc.zip"

PROJECT_ROOT = Path(__file__).resolve().parent.parent
LOCAL_CONFIG_DIR = PROJECT_ROOT / "config"
LOCAL_DOMAINS_FILE = LOCAL_CONFIG_DIR / "domains.txt"
LOCAL_STRATEGIES_FILE = LOCAL_CONFIG_DIR / "strategies.json"

APP_DIR = Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local"))) / APP_NAME
BIN_DIR = APP_DIR / "bin"
DENO_EXE = BIN_DIR / "deno.exe"
BUNDLE_DIR = APP_DIR / "bundle"
LOGS_DIR = APP_DIR / "logs"
MAIN_LOG_FILE = LOGS_DIR / "yt-zapret2.log"
WINWS2_DEBUG_LOG = LOGS_DIR / "winws2_debug.log"
BLOCKCHECK_LOG_FILE = LOGS_DIR / "blockcheck2.log"
STATE_FILE = APP_DIR / "state.json"

RUNTIME_DOMAINS_FILE = APP_DIR / "domains.txt"
RUNTIME_STRATEGIES_FILE = APP_DIR / "strategies.json"

DEFAULT_STATE: dict[str, Any] = {
    "bundle_commit": "",
    "deno_version": "",
    "strategies_version": "",
    "remote_config_base_url": "",
    "selected_strategy_id": "",
    "selected_strategy_name": "",
    "selected_mode": "",
    "custom_tcp_args": [],
    "custom_udp_args": [],
    "custom_raw_args": [],
    "last_speed_mbps": 0.0,
}


def ensure_app_dirs() -> None:
    APP_DIR.mkdir(parents=True, exist_ok=True)
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    LOGS_DIR.mkdir(parents=True, exist_ok=True)


def setup_logging() -> logging.Logger:
    """Configure deep rotating file logging for diagnostics."""
    ensure_app_dirs()

    root_logger = logging.getLogger()
    root_logger.setLevel(logging.DEBUG)

    for handler in list(root_logger.handlers):
        root_logger.removeHandler(handler)
        try:
            handler.close()
        except Exception:
            pass

    file_handler = RotatingFileHandler(
        MAIN_LOG_FILE,
        maxBytes=10 * 1024 * 1024,
        backupCount=5,
        encoding="utf-8",
    )
    file_handler.setLevel(logging.DEBUG)
    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(name)s:%(funcName)s:%(lineno)d | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    file_handler.setFormatter(formatter)
    root_logger.addHandler(file_handler)

    logging.getLogger("httpcore").setLevel(logging.INFO)
    logging.getLogger("httpx").setLevel(logging.INFO)

    logger = logging.getLogger(APP_NAME)
    logger.info("=" * 72)
    logger.info("Session started | Python %s | OS: %s %s (%s)", sys.version.split()[0], platform.system(),
                platform.release(), platform.version())
    logger.info("Executable: %s | CWD: %s | AppDir: %s", sys.executable, Path.cwd(), APP_DIR)
    logger.info("Admin privileges: %s", is_admin())
    return logger


def shutdown_logging() -> None:
    root_logger = logging.getLogger()
    for handler in list(root_logger.handlers):
        root_logger.removeHandler(handler)
        try:
            handler.flush()
            handler.close()
        except Exception:
            pass


def load_state() -> dict[str, Any]:
    ensure_app_dirs()
    state = dict(DEFAULT_STATE)
    if STATE_FILE.exists():
        try:
            raw = json.loads(STATE_FILE.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                state.update(raw)
        except Exception as exc:
            logging.getLogger(__name__).exception("Failed to read state.json: %s", exc)
    return state


def save_state(state: dict[str, Any]) -> None:
    ensure_app_dirs()
    merged = dict(DEFAULT_STATE)
    merged.update(state)
    STATE_FILE.write_text(json.dumps(merged, ensure_ascii=False, indent=2), encoding="utf-8")
    logging.getLogger(__name__).debug("Saved state.json: %s", merged)


def is_admin() -> bool:
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin() -> bool:
    if os.name != "nt":
        return False
    script = str(Path(sys.argv[0]).resolve())
    args = " ".join(f'"{a}"' for a in sys.argv[1:])
    params = f'"{script}" {args}'.strip()
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, str(PROJECT_ROOT), 1)
    return rc > 32
