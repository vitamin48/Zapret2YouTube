from __future__ import annotations

import errno
import json
import logging
import shutil
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

import httpx
from rich.progress import (
    BarColumn,
    DownloadColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeRemainingColumn,
    TransferSpeedColumn,
)

from config.settings import (
    APP_DIR,
    BIN_DIR,
    BUNDLE_COMMIT_API,
    BUNDLE_DIR,
    BUNDLE_ZIP_URL,
    DENO_API_URL,
    DENO_EXE,
    DENO_ZIP_URL,
    LOCAL_DOMAINS_FILE,
    LOCAL_STRATEGIES_FILE,
    RUNTIME_DOMAINS_FILE,
    RUNTIME_STRATEGIES_FILE,
    ensure_app_dirs,
    load_state,
    save_state,
)

if TYPE_CHECKING:
    from rich.console import Console

logger = logging.getLogger(__name__)


@dataclass
class BundlePaths:
    root_dir: Path
    winws2_exe: Path
    lua_lib: Path
    lua_antidpi: Path
    lua_auto: Path
    cygwin_bash: Path | None
    blockcheck2_sh: Path | None


def _get_app_tmp_dir(prefix: str) -> Path:
    base_tmp = APP_DIR / "_tmp"
    base_tmp.mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix=prefix, dir=str(base_tmp)))


def _cleanup_app_tmp(tmp_dir: Path) -> None:
    shutil.rmtree(tmp_dir, ignore_errors=True)
    base_tmp = APP_DIR / "_tmp"
    try:
        if base_tmp.exists() and not any(base_tmp.iterdir()):
            base_tmp.rmdir()
    except Exception:
        pass


def _stream_download_with_progress(
        url: str,
        dest_path: Path,
        description: str,
        console: Console | None = None,
) -> None:
    with httpx.Client(timeout=120.0, trust_env=False, follow_redirects=True) as client:
        with client.stream("GET", url) as stream:
            stream.raise_for_status()
            total_header = stream.headers.get("Content-Length")
            total_bytes = int(total_header) if (total_header and total_header.isdigit()) else None

            progress = Progress(
                SpinnerColumn(),
                TextColumn("[cyan]{task.description}"),
                BarColumn(bar_width=28),
                DownloadColumn(),
                TransferSpeedColumn(),
                TimeRemainingColumn(),
                console=console,
                transient=True,
            )
            with progress:
                task_id = progress.add_task(description, total=total_bytes)
                with dest_path.open("wb") as f:
                    for chunk in stream.iter_bytes(chunk_size=65536):
                        f.write(chunk)
                        progress.update(task_id, advance=len(chunk))


def discover_bundle_paths() -> BundlePaths | None:
    """Locate winws2.exe (standalone with cygwin1.dll), Lua libs, and blockcheck2 inside BUNDLE_DIR."""
    if not BUNDLE_DIR.exists():
        return None

    winws2_candidates = list(BUNDLE_DIR.rglob("winws2.exe"))
    standalone_exe: Path | None = None
    for cand in winws2_candidates:
        if (cand.parent / "cygwin1.dll").exists():
            standalone_exe = cand
            break
    if standalone_exe is None and winws2_candidates:
        for cand in winws2_candidates:
            if "blockcheck" not in [p.lower() for p in cand.parts]:
                standalone_exe = cand
                break
    if standalone_exe is None:
        logger.error("winws2.exe not found inside %s", BUNDLE_DIR)
        return None

    def _find_lua(filename: str) -> Path | None:
        matches = list(BUNDLE_DIR.rglob(filename))
        if not matches:
            return None
        matches.sort(key=lambda p: (0 if "zapret2" in str(p).lower() else 1, len(str(p))))
        return matches[0]

    lua_lib = _find_lua("zapret-lib.lua")
    lua_antidpi = _find_lua("zapret-antidpi.lua")
    lua_auto = _find_lua("zapret-auto.lua")

    if not (lua_lib and lua_antidpi and lua_auto):
        logger.error(
            "Missing required Lua files in bundle: lib=%s antidpi=%s auto=%s",
            lua_lib,
            lua_antidpi,
            lua_auto,
        )
        return None

    bash_matches = [p for p in BUNDLE_DIR.rglob("bash.exe") if "cygwin" in str(p).lower()]
    cygwin_bash = bash_matches[0] if bash_matches else None

    bc2_matches = list(BUNDLE_DIR.rglob("blockcheck2.sh"))
    blockcheck2_sh = bc2_matches[0] if bc2_matches else None

    paths = BundlePaths(
        root_dir=BUNDLE_DIR,
        winws2_exe=standalone_exe,
        lua_lib=lua_lib,
        lua_antidpi=lua_antidpi,
        lua_auto=lua_auto,
        cygwin_bash=cygwin_bash,
        blockcheck2_sh=blockcheck2_sh,
    )
    logger.debug("Discovered bundle paths: %s", paths)
    return paths


def sync_runtime_configs() -> tuple[bool, str]:
    """Ensure domains.txt and strategies.json exist in APP_DIR and optionally update from remote URL."""
    ensure_app_dirs()
    state = load_state()

    if LOCAL_DOMAINS_FILE.exists():
        if not RUNTIME_DOMAINS_FILE.exists() or LOCAL_DOMAINS_FILE.stat().st_mtime > RUNTIME_DOMAINS_FILE.stat().st_mtime:
            shutil.copy2(LOCAL_DOMAINS_FILE, RUNTIME_DOMAINS_FILE)
            logger.info("Synced local domains.txt -> %s", RUNTIME_DOMAINS_FILE)

    if LOCAL_STRATEGIES_FILE.exists():
        if not RUNTIME_STRATEGIES_FILE.exists() or LOCAL_STRATEGIES_FILE.stat().st_mtime > RUNTIME_STRATEGIES_FILE.stat().st_mtime:
            shutil.copy2(LOCAL_STRATEGIES_FILE, RUNTIME_STRATEGIES_FILE)
            logger.info("Synced local strategies.json -> %s", RUNTIME_STRATEGIES_FILE)

    remote_base = (state.get("remote_config_base_url") or "").strip().rstrip("/")
    if not remote_base:
        return True, "Используются локальные актуальные стратегии и список доменов."

    try:
        with httpx.Client(timeout=10.0, trust_env=False, follow_redirects=True) as client:
            strat_resp = client.get(f"{remote_base}/strategies.json")
            if strat_resp.status_code == 200:
                parsed = json.loads(strat_resp.text)
                if "strategies" in parsed and isinstance(parsed["strategies"], list):
                    RUNTIME_STRATEGIES_FILE.write_text(strat_resp.text, encoding="utf-8")
                    state["strategies_version"] = str(parsed.get("version", ""))
                    logger.info("Updated strategies.json from remote (%s)", remote_base)

            dom_resp = client.get(f"{remote_base}/domains.txt")
            if dom_resp.status_code == 200 and "youtube.com" in dom_resp.text:
                RUNTIME_DOMAINS_FILE.write_text(dom_resp.text, encoding="utf-8")
                logger.info("Updated domains.txt from remote (%s)", remote_base)

        save_state(state)
        return True, "Стратегии и список доменов обновлены с удалённого источника."
    except Exception as exc:
        logger.warning("Remote config sync failed: %s", exc)
        return False, f"Удалённое обновление конфигов не удалось ({exc}); оставлены локальные."


def check_and_update_bundle(
        force: bool = False,
        console: Console | None = None,
) -> tuple[bool, str, BundlePaths | None]:
    """Check GitHub master commit of bol-van/zapret-win-bundle and download/extract inside APP_DIR/_tmp."""
    ensure_app_dirs()
    state = load_state()
    current_sha = state.get("bundle_commit", "")
    existing_paths = discover_bundle_paths()

    latest_sha = ""
    try:
        with httpx.Client(
                timeout=10.0,
                trust_env=False,
                headers={"User-Agent": "yt-zapret2-updater"},
                follow_redirects=True,
        ) as client:
            resp = client.get(BUNDLE_COMMIT_API)
            if resp.status_code == 200:
                latest_sha = str(resp.json().get("sha", ""))
                logger.info("Latest bol-van/zapret-win-bundle commit: %s (installed: %s)", latest_sha,
                            current_sha or "none")
            else:
                logger.warning("GitHub API returned HTTP %s: %s", resp.status_code, resp.text[:200])
    except Exception as exc:
        logger.warning("Failed to check bol-van/zapret-win-bundle commit: %s", exc)

    need_download = force or (existing_paths is None) or (bool(latest_sha) and latest_sha != current_sha)
    if not need_download:
        return True, f"Движок zapret2 актуален ({current_sha[:7] or 'local'}).", existing_paths

    logger.info("Downloading zapret-win-bundle from %s ...", BUNDLE_ZIP_URL)
    tmp_dir = _get_app_tmp_dir("bundle_")
    zip_path = tmp_dir / "bundle.zip"
    extract_dir = tmp_dir / "extracted"

    try:
        _stream_download_with_progress(
            url=BUNDLE_ZIP_URL,
            dest_path=zip_path,
            description="Скачиваю zapret-win-bundle",
            console=console,
        )

        with zipfile.ZipFile(zip_path, "r") as zf:
            zf.extractall(extract_dir)

        subfolders = [p for p in extract_dir.iterdir() if p.is_dir()]
        source_root = subfolders[0] if len(subfolders) == 1 else extract_dir

        if BUNDLE_DIR.exists():
            shutil.rmtree(BUNDLE_DIR)
        shutil.move(str(source_root), str(BUNDLE_DIR))

        paths = discover_bundle_paths()
        if paths is None:
            raise RuntimeError("Скачанный архив не содержит winws2.exe и обязательных Lua-модулей.")

        if latest_sha:
            state["bundle_commit"] = latest_sha
            save_state(state)

        return True, f"Движок zapret2 обновлён ({latest_sha[:7] if latest_sha else 'master'}).", paths
    except OSError as exc:
        logger.exception("Bundle download/install OS error: %s", exc)
        av_hint = ""
        if exc.errno in (errno.EINVAL, errno.EACCES, errno.ENOENT):
            av_hint = (
                f" Файл заблокирован или удалён антивирусом/Защитником Windows! "
                f"Добавьте папку {APP_DIR} в исключения антивируса и повторите."
            )
        if existing_paths is not None:
            return False, f"Ошибка обновления ({exc}).{av_hint} Используется локальная версия.", existing_paths
        return False, f"Ошибка загрузки zapret-win-bundle ({exc}).{av_hint}", None
    except Exception as exc:
        logger.exception("Bundle download/install failed: %s", exc)
        if existing_paths is not None:
            return False, f"Ошибка обновления ({exc}), используется локальная версия.", existing_paths
        return False, f"Критическая ошибка загрузки zapret-win-bundle: {exc}", None
    finally:
        _cleanup_app_tmp(tmp_dir)


def check_and_update_deno(
        force: bool = False,
        console: Console | None = None,
) -> tuple[bool, str, Path | None]:
    """Download/update official deno.exe for yt-dlp YouTube JS challenge solving."""
    ensure_app_dirs()
    BIN_DIR.mkdir(parents=True, exist_ok=True)
    state = load_state()
    current_ver = state.get("deno_version", "")
    latest_ver = ""
    download_url = DENO_ZIP_URL

    try:
        with httpx.Client(
                timeout=10.0,
                trust_env=False,
                headers={"User-Agent": "yt-zapret2-deno-updater"},
                follow_redirects=True,
        ) as client:
            resp = client.get(DENO_API_URL)
            if resp.status_code == 200:
                data = resp.json()
                latest_ver = str(data.get("tag_name", ""))
                for asset in data.get("assets", []):
                    if asset.get("name") == "deno-x86_64-pc-windows-msvc.zip":
                        download_url = asset.get("browser_download_url") or download_url
                        break
                logger.info("Latest Deno release: %s (installed: %s)", latest_ver, current_ver or "none")
    except Exception as exc:
        logger.warning("Failed to check Deno version: %s", exc)

    need_download = force or (not DENO_EXE.exists()) or (bool(latest_ver) and latest_ver != current_ver)
    if not need_download:
        return True, f"JS-рантайм Deno актуален ({current_ver or 'local'}).", DENO_EXE

    logger.info("Downloading Deno from %s ...", download_url)
    tmp_dir = _get_app_tmp_dir("deno_")
    zip_path = tmp_dir / "deno.zip"
    extract_dir = tmp_dir / "extracted"

    try:
        _stream_download_with_progress(
            url=download_url,
            dest_path=zip_path,
            description=f"Скачиваю Deno ({latest_ver or 'latest'})",
            console=console,
        )

        with zipfile.ZipFile(zip_path, "r") as zf:
            zf.extractall(extract_dir)

        found = next(extract_dir.rglob("deno.exe"), None)
        if not found:
            raise RuntimeError("В архиве не найден deno.exe")

        shutil.copy2(found, DENO_EXE)
        if latest_ver:
            state["deno_version"] = latest_ver
            save_state(state)

        return True, f"JS-рантайм Deno обновлён ({latest_ver or 'latest'}).", DENO_EXE
    except Exception as exc:
        logger.exception("Deno download failed: %s", exc)
        if DENO_EXE.exists():
            return False, f"Ошибка обновления Deno ({exc}), используется локальная версия.", DENO_EXE
        return False, f"Не удалось скачать Deno ({exc}).", None
    finally:
        _cleanup_app_tmp(tmp_dir)
