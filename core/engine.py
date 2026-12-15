from __future__ import annotations

import logging
import subprocess
import threading
from pathlib import Path
from typing import Callable

from config.settings import WINWS2_DEBUG_LOG
from core.updater import BundlePaths

logger = logging.getLogger(__name__)


def build_winws2_args(
        bundle: BundlePaths,
        domains_file: Path,
        tcp_args: list[str] | None = None,
        udp_args: list[str] | None = None,
        raw_args: list[str] | None = None,
        debug_log: Path | None = None,
) -> list[str]:
    """Build strict YouTube-only command-line arguments for winws2.exe."""
    args: list[str] = [
        "--wf-tcp-out=80,443",
        "--wf-udp-out=443",
        "--ctrack-disable=0",
        f"--lua-init=@{bundle.lua_lib}",
        f"--lua-init=@{bundle.lua_antidpi}",
        f"--lua-init=@{bundle.lua_auto}",
    ]

    if debug_log is not None:
        args.append(f"--debug=@{debug_log}")

    if raw_args:
        # Resolve {HOSTLIST} placeholder if strategy uses raw profile blocks (e.g. circular / blockcheck)
        for token in raw_args:
            args.append(token.replace("{HOSTLIST}", str(domains_file)))
        return args

    if tcp_args:
        args.extend([
            "--filter-tcp=443",
            "--filter-l7=tls",
            f"--hostlist={domains_file}",
        ])
        args.extend(tcp_args)

    if udp_args:
        if tcp_args:
            args.append("--new")
        args.extend([
            "--filter-udp=443",
            "--filter-l7=quic",
            f"--hostlist={domains_file}",
        ])
        args.extend(udp_args)

    return args


class Winws2Engine:
    """Lifecycle manager for winws2.exe subprocess with full diagnostic logging."""

    def __init__(self, bundle: BundlePaths) -> None:
        self.bundle = bundle
        self.process: subprocess.Popen[str] | None = None
        self._reader_thread: threading.Thread | None = None
        self._stop_event = threading.Event()

    def is_running(self) -> bool:
        return self.process is not None and self.process.poll() is None

    def start(
            self,
            domains_file: Path,
            tcp_args: list[str] | None = None,
            udp_args: list[str] | None = None,
            raw_args: list[str] | None = None,
            enable_debug_log: bool = False,
            on_line: Callable[[str], None] | None = None,
    ) -> None:
        if self.is_running():
            self.stop()

        debug_path = WINWS2_DEBUG_LOG if enable_debug_log else None
        if debug_path and debug_path.exists():
            try:
                if debug_path.stat().st_size > 10 * 1024 * 1024:
                    debug_path.unlink()
            except Exception:
                pass

        cli_args = build_winws2_args(
            bundle=self.bundle,
            domains_file=domains_file,
            tcp_args=tcp_args,
            udp_args=udp_args,
            raw_args=raw_args,
            debug_log=debug_path,
        )
        cmd = [str(self.bundle.winws2_exe)] + cli_args
        logger.info("Starting winws2.exe: %s", subprocess.list2cmdline(cmd))

        self._stop_event.clear()
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        self.process = subprocess.Popen(
            cmd,
            cwd=str(self.bundle.winws2_exe.parent),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=creationflags,
        )

        def _pump() -> None:
            assert self.process is not None and self.process.stdout is not None
            for raw_line in self.process.stdout:
                if self._stop_event.is_set():
                    break
                line = raw_line.rstrip("\r\n")
                if line:
                    logger.debug("[winws2] %s", line)
                    if on_line is not None:
                        on_line(line)

        self._reader_thread = threading.Thread(target=_pump, daemon=True)
        self._reader_thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self.process is not None:
            pid = self.process.pid
            if self.process.poll() is None:
                logger.info("Stopping winws2.exe (PID=%s)...", pid)
                try:
                    self.process.terminate()
                    self.process.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    logger.warning("winws2.exe (PID=%s) did not terminate gracefully, killing...", pid)
                    self.process.kill()
                    self.process.wait(timeout=2.0)
            rc = self.process.returncode
            logger.info("winws2.exe exited with code %s", rc)
            self.process = None

        if self._reader_thread is not None:
            self._reader_thread.join(timeout=1.5)
            self._reader_thread = None
