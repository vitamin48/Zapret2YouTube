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
    "https://www.youtube.com/watch?v=M7lc1UVf-VE",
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


def _collect_candidate_urls(info: dict | None) -> list[str]:
    """Extract direct googlevideo.com stream URLs from yt-dlp info dict without needing JS runtime."""
    if not isinstance(info, dict):
        return []

    scored: list[tuple[int, str]] = []
    for fmt in info.get("formats") or []:
        if not isinstance(fmt, dict):
            continue
        url = fmt.get("url") or ""
        if not url.startswith("http") or "googlevideo.com" not in url:
            continue

        ext = (fmt.get("ext") or "").lower()
        note = (fmt.get("format_note") or "").lower()
        proto = (fmt.get("protocol") or "").lower()
        if ext == "mhtml" or "storyboard" in note:
            continue
        if fmt.get("vcodec") == "none" and fmt.get("acodec") == "none":
            continue

        prio = 0
        if str(fmt.get("format_id")) == "18":
            prio += 100
        if proto == "https" and "videoplayback" in url:
            prio += 50
        if fmt.get("vcodec") != "none" and fmt.get("acodec") != "none":
            prio += 20
        if "m3u8" in proto or ".m3u8" in url:
            prio -= 40
        tbr = fmt.get("tbr") or 0
        try:
            prio += min(int(float(tbr) // 100), 15)
        except (TypeError, ValueError):
            pass

        scored.append((prio, url))

    top_url = info.get("url")
    if isinstance(top_url, str) and top_url.startswith("http") and "googlevideo.com" in top_url:
        scored.append((80, top_url))

    scored.sort(key=lambda item: item[0], reverse=True)
    unique_urls: list[str] = []
    for _, url in scored:
        if url not in unique_urls:
            unique_urls.append(url)
        if len(unique_urls) >= 3:
            break
    return unique_urls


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

    def _extract_googlevideo_urls(self) -> tuple[list[str], str]:
        client_profiles = [
            ["android_vr"],
            ["tv", "web_safari", "web"],
        ]
        last_err = ""

        for clients in client_profiles:
            ydl_opts = {
                "quiet": True,
                "no_warnings": True,
                "skip_download": True,
                "ignore_no_formats_error": True,
                "format": "18/b/bv*/ba",
                "socket_timeout": 7,
                "retries": 1,
                "nocheckcertificate": False,
                "extractor_args": {"youtube": {"player_client": clients}},
                "logger": _YtdlpLogger(),
            }
            for video_url in TEST_VIDEO_URLS:
                try:
                    with yt_dlp.YoutubeDL(ydl_opts) as ydl:
                        info = ydl.extract_info(video_url, download=False)
                    urls = _collect_candidate_urls(info)
                    if urls:
                        logger.info(
                            "Extracted %d googlevideo URL(s) via %s (primary host: %s)",
                            len(urls),
                            clients,
                            urlparse(urls[0]).netloc,
                        )
                        return urls, ""
                    last_err = f"Форматы googlevideo не найдены (clients={clients})"
                except Exception as exc:
                    last_err = str(exc)
                    logger.warning("yt-dlp failed for %s (clients=%s): %s", video_url, clients, exc)

        return [], f"yt-dlp extraction failed: {last_err}"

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

        stream_urls, ext_err = self._extract_googlevideo_urls()
        if not stream_urls:
            res.error = ext_err
            return res

        last_gv_err = ""
        for url in stream_urls:
            res.stream_host = urlparse(url).netloc
            gv_ok, mbps, downloaded, elapsed, gv_err = self._measure_googlevideo_stream(url)
            res.googlevideo_ok = gv_ok
            res.googlevideo_speed_mbps = mbps
            res.downloaded_bytes = downloaded
            res.elapsed_sec = elapsed
            res.error = gv_err
            if gv_ok:
                return res
            last_gv_err = gv_err

        res.error = last_gv_err
        return res
