from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from urllib.parse import urlparse

import httpx
import yt_dlp

logger = logging.getLogger(__name__)

TEST_VIDEO_URLS = [
    "https://www.youtube.com/watch?v=aqz-KE-bpKQ",
    "https://www.youtube.com/watch?v=jNQXAC9IVRw",
]

TARGET_DOWNLOAD_BYTES = 1_572_864  # 1.5 MB stream sample


@dataclass
class DeepTestResult:
    youtube_ok: bool = False
    youtube_status: int = 0
    youtube_ms: float = 0.0
    googlevideo_ok: bool = False
    googlevideo_speed_mbps: float = 0.0
    downloaded_bytes: int = 0
    elapsed_sec: float = 0.0
    stream_host: str = ""
    error: str = ""

    @property
    def success(self) -> bool:
        return self.youtube_ok and self.googlevideo_ok

    @property
    def score(self) -> float:
        if not self.youtube_ok:
            return 0.0
        if not self.googlevideo_ok:
            return 1.0
        # Reward high googlevideo throughput and lower initial handshake latency
        latency_penalty = min(self.youtube_ms / 1000.0, 2.0)
        return round(100.0 + self.googlevideo_speed_mbps * 10.0 - latency_penalty, 2)


class _YtdlpLogger:
    def debug(self, msg: str) -> None:
        logger.debug("[yt-dlp] %s", msg)

    def warning(self, msg: str) -> None:
        logger.warning("[yt-dlp] %s", msg)

    def error(self, msg: str) -> None:
        logger.error("[yt-dlp] %s", msg)


class YouTubeDeepTester:
    """Deep tester: TLS/HTTP check on youtube.com + real chunk download from googlevideo.com."""

    def _check_youtube_page(self) -> tuple[bool, int, float, str]:
        t0 = time.perf_counter()
        try:
            with httpx.Client(
                    timeout=httpx.Timeout(connect=5.0, read=6.0, write=5.0, pool=5.0),
                    trust_env=False,
                    follow_redirects=True,
                    headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"},
            ) as client:
                resp = client.get("https://www.youtube.com/generate_204")
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                ok = resp.status_code in (200, 204)
                logger.info("youtube.com probe: status=%s ok=%s latency=%.1fms", resp.status_code, ok, elapsed_ms)
                return ok, resp.status_code, elapsed_ms, ""
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            logger.warning("youtube.com probe failed after %.1fms: %s", elapsed_ms, exc)
            return False, 0, elapsed_ms, f"youtube.com error: {exc}"

    def _extract_googlevideo_url(self) -> tuple[str | None, str]:
        ydl_opts = {
            "quiet": True,
            "no_warnings": True,
            "skip_download": True,
            "format": "best[ext=mp4][height<=720]/best[height<=720]/best",
            "socket_timeout": 7,
            "retries": 1,
            "nocheckcertificate": False,
            "logger": _YtdlpLogger(),
        }
        last_err = ""
        for video_url in TEST_VIDEO_URLS:
            try:
                with yt_dlp.YoutubeDL(ydl_opts) as ydl:
                    info = ydl.extract_info(video_url, download=False)
                stream_url = info.get("url") if isinstance(info, dict) else None
                if not stream_url and isinstance(info, dict):
                    for fmt in info.get("formats", []):
                        if fmt.get("url") and "googlevideo.com" in fmt["url"]:
                            stream_url = fmt["url"]
                            break
                if stream_url:
                    host = urlparse(stream_url).netloc
                    logger.info("Extracted googlevideo stream host: %s", host)
                    return stream_url, ""
            except Exception as exc:
                last_err = str(exc)
                logger.warning("yt-dlp failed for %s: %s", video_url, exc)
        return None, f"yt-dlp extraction failed: {last_err}"

    def _measure_googlevideo_stream(self, stream_url: str) -> tuple[bool, float, int, float, str]:
        host = urlparse(stream_url).netloc
        total = 0
        t0 = time.perf_counter()
        try:
            with httpx.Client(
                    timeout=httpx.Timeout(connect=5.0, read=6.0, write=5.0, pool=5.0),
                    trust_env=False,
                    follow_redirects=True,
                    headers={
                        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
                        "Range": f"bytes=0-{TARGET_DOWNLOAD_BYTES - 1}",
                    },
            ) as client:
                with client.stream("GET", stream_url) as resp:
                    if resp.status_code not in (200, 206):
                        return False, 0.0, 0, 0.0, f"HTTP {resp.status_code} от {host}"
                    for chunk in resp.iter_bytes(chunk_size=32768):
                        total += len(chunk)
                        if total >= TARGET_DOWNLOAD_BYTES:
                            break
                        # Abort slow stall if > 10s spent without completing 1.5 MB
                        if (time.perf_counter() - t0) > 10.0:
                            break

            elapsed = max(time.perf_counter() - t0, 0.001)
            mbps = (total * 8.0) / (elapsed * 1_000_000.0)
            ok = total >= 262_144 and mbps >= 0.4  # Minimum 256 KB & 0.4 Mbps to reject 16KB-stall
            logger.info(
                "googlevideo probe (%s): bytes=%s elapsed=%.2fs speed=%.2f Mbps ok=%s",
                host,
                total,
                elapsed,
                mbps,
                ok,
            )
            err = "" if ok else f"Обрыв/низкая скорость ({total} байт, {mbps:.2f} Мбит/с)"
            return ok, mbps, total, elapsed, err
        except Exception as exc:
            elapsed = max(time.perf_counter() - t0, 0.001)
            mbps = (total * 8.0) / (elapsed * 1_000_000.0)
            logger.warning("googlevideo stream failed (%s) after %s bytes: %s", host, total, exc)
            return False, mbps, total, elapsed, f"googlevideo stall/error ({total} байт): {exc}"

    def run_deep_test(self) -> DeepTestResult:
        res = DeepTestResult()
        yt_ok, yt_status, yt_ms, yt_err = self._check_youtube_page()
        res.youtube_ok = yt_ok
        res.youtube_status = yt_status
        res.youtube_ms = yt_ms
        if not yt_ok:
            res.error = yt_err
            return res

        stream_url, ext_err = self._extract_googlevideo_url()
        if not stream_url:
            res.error = ext_err
            return res

        res.stream_host = urlparse(stream_url).netloc
        gv_ok, mbps, downloaded, elapsed, gv_err = self._measure_googlevideo_stream(stream_url)
        res.googlevideo_ok = gv_ok
        res.googlevideo_speed_mbps = mbps
        res.downloaded_bytes = downloaded
        res.elapsed_sec = elapsed
        res.error = gv_err
        return res
