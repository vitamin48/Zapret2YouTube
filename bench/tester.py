from __future__ import annotations

import json
import logging
import socket
import subprocess
import time
from dataclasses import dataclass
from urllib.parse import urljoin, urlparse

import httpx
import yt_dlp

from config.settings import DENO_EXE

logger = logging.getLogger(__name__)

TEST_VIDEO_URLS = [
    "https://www.youtube.com/watch?v=aqz-KE-bpKQ",
    "https://www.youtube.com/watch?v=M7lc1UVf-VE",
]

TARGET_DOWNLOAD_BYTES = 1_572_864  # 1.5 MB stream sample


def check_system_dns(host: str = "www.youtube.com") -> tuple[bool, list[str], str]:
    """Verify system DNS resolution before running strategy benchmarks."""
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        ips = sorted({info[4][0] for info in infos})
        logger.info("System DNS OK for %s -> %s", host, ips)
        return True, ips, ""
    except socket.gaierror as exc:
        dns_details = ""
        try:
            res = subprocess.run(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-Command",
                    "Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses } | Select-Object InterfaceAlias,ServerAddresses | ConvertTo-Json -Compress",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
            )
            if res.returncode == 0 and res.stdout.strip():
                parsed = json.loads(res.stdout.strip())
                if isinstance(parsed, dict):
                    parsed = [parsed]
                parts = [f"{item.get('InterfaceAlias')}: {','.join(item.get('ServerAddresses') or [])}" for item in
                         parsed]
                dns_details = "; ".join(parts)
        except Exception:
            pass
        logger.error("System DNS failed for %s: %s | Active DNS: %s", host, exc, dns_details or "unknown")
        return False, [], f"{exc}" + (f" | Активные DNS: {dns_details}" if dns_details else "")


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
        latency_penalty = min(self.youtube_ms / 1000.0, 2.0)
        return round(100.0 + self.googlevideo_speed_mbps * 10.0 - latency_penalty, 2)


@dataclass
class _StreamCandidate:
    priority: int
    url: str
    headers: dict[str, str]
    is_hls: bool


class _YtdlpLogger:
    def debug(self, msg: str) -> None:
        logger.debug("[yt-dlp] %s", msg)

    def warning(self, msg: str) -> None:
        logger.warning("[yt-dlp] %s", msg)

    def error(self, msg: str) -> None:
        logger.error("[yt-dlp] %s", msg)


def _collect_candidates(info: dict | None) -> list[_StreamCandidate]:
    """Collect googlevideo.com direct or HLS candidates with their exact yt-dlp http_headers."""
    if not isinstance(info, dict):
        return []

    base_headers = dict(info.get("http_headers") or {})
    candidates: list[_StreamCandidate] = []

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

        is_hls = ("m3u8" in proto) or (".m3u8" in url) or ("manifest.googlevideo.com" in url)
        headers = dict(fmt.get("http_headers") or base_headers)

        prio = 0
        if not is_hls and "videoplayback" in url:
            prio += 80
        if str(fmt.get("format_id")) == "18":
            prio += 60
        if ext == "mp4" and fmt.get("vcodec") != "none":
            prio += 30
        if is_hls:
            prio += 20
        try:
            tbr = float(fmt.get("tbr") or 0)
            prio += min(int(tbr // 150), 20)
        except (TypeError, ValueError):
            pass

        candidates.append(_StreamCandidate(priority=prio, url=url, headers=headers, is_hls=is_hls))

    top_url = info.get("url")
    if isinstance(top_url, str) and top_url.startswith("http") and "googlevideo.com" in top_url:
        is_hls = ".m3u8" in top_url or "manifest.googlevideo.com" in top_url
        candidates.append(_StreamCandidate(priority=90, url=top_url, headers=base_headers, is_hls=is_hls))

    candidates.sort(key=lambda c: c.priority, reverse=True)
    seen: set[str] = set()
    unique: list[_StreamCandidate] = []
    for cand in candidates:
        if cand.url not in seen:
            seen.add(cand.url)
            unique.append(cand)
        if len(unique) >= 4:
            break
    return unique


class YouTubeDeepTester:
    """Deep tester: TLS/HTTP check on youtube.com + JS-solved googlevideo.com download via Deno + yt-dlp."""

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

    def _extract_candidates(self) -> tuple[list[_StreamCandidate], str]:
        client_profiles: list[list[str] | None] = [
            None,  # Default clients (with Deno JS runtime, full web/tv formats work!)
            ["tv", "web_safari"],
            ["android"],
        ]
        all_candidates: list[_StreamCandidate] = []
        seen_urls: set[str] = set()
        last_err = ""

        has_deno = DENO_EXE.exists()
        logger.debug("yt-dlp extraction using deno=%s (%s)", has_deno, DENO_EXE)

        for clients in client_profiles:
            ydl_opts: dict = {
                "quiet": True,
                "no_warnings": True,
                "skip_download": True,
                "ignore_no_formats_error": True,
                "format": "best[ext=mp4][height<=720]/18/95/94/b/bv*/ba",
                "socket_timeout": 8,
                "retries": 1,
                "logger": _YtdlpLogger(),
            }
            if has_deno:
                ydl_opts["js_runtimes"] = {"deno": {"path": str(DENO_EXE)}}
            if clients is not None:
                ydl_opts["extractor_args"] = {"youtube": {"player_client": clients}}

            for video_url in TEST_VIDEO_URLS:
                try:
                    with yt_dlp.YoutubeDL(ydl_opts) as ydl:
                        info = ydl.extract_info(video_url, download=False)
                    found = _collect_candidates(info)
                    for cand in found:
                        if cand.url not in seen_urls:
                            seen_urls.add(cand.url)
                            all_candidates.append(cand)
                    if found:
                        logger.info("Extracted %d candidate(s) via profile=%s", len(found), clients or "default")
                        break
                    last_err = f"Форматы googlevideo не найдены (profile={clients or 'default'})"
                except Exception as exc:
                    last_err = str(exc)
                    logger.warning("yt-dlp failed for %s (profile=%s): %s", video_url, clients or "default", exc)

            if len(all_candidates) >= 4:
                break

        if not all_candidates:
            return [], f"yt-dlp extraction failed: {last_err}"
        return all_candidates[:6], ""

    def _resolve_hls_segments(self, client: httpx.Client, playlist_url: str, depth: int = 0) -> list[str]:
        if depth > 2:
            return []
        resp = client.get(playlist_url)
        if resp.status_code != 200:
            raise RuntimeError(f"HLS HTTP {resp.status_code} от {urlparse(playlist_url).netloc}")

        lines = [ln.strip() for ln in resp.text.splitlines() if ln.strip()]
        sub_playlists: list[str] = []
        segments: list[str] = []

        for ln in lines:
            if ln.startswith("#"):
                continue
            full_url = urljoin(playlist_url, ln)
            if ".m3u8" in full_url or "playlist/index.m3u8" in full_url:
                sub_playlists.append(full_url)
            else:
                segments.append(full_url)

        if segments:
            return segments
        if sub_playlists:
            return self._resolve_hls_segments(client, sub_playlists[0], depth + 1)
        return []

    def _measure_candidate(self, cand: _StreamCandidate) -> tuple[bool, float, int, float, str, str]:
        host = urlparse(cand.url).netloc
        headers = dict(cand.headers) if cand.headers else {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        }

        total = 0
        t0 = time.perf_counter()
        try:
            with httpx.Client(
                    timeout=httpx.Timeout(connect=5.0, read=6.0, write=5.0, pool=5.0),
                    trust_env=False,
                    follow_redirects=True,
                    headers=headers,
            ) as client:
                if cand.is_hls:
                    seg_urls = self._resolve_hls_segments(client, cand.url)
                    if not seg_urls:
                        return False, 0.0, 0, 0.0, host, f"Пустой HLS-плейлист от {host}"
                    host = urlparse(seg_urls[0]).netloc
                    for seg_url in seg_urls[:6]:
                        with client.stream("GET", seg_url) as resp:
                            if resp.status_code not in (200, 206):
                                return False, 0.0, total, time.perf_counter() - t0, host, f"HTTP {resp.status_code} от {host}"
                            for chunk in resp.iter_bytes(chunk_size=32768):
                                total += len(chunk)
                                if total >= TARGET_DOWNLOAD_BYTES or (time.perf_counter() - t0) > 10.0:
                                    break
                        if total >= TARGET_DOWNLOAD_BYTES or (time.perf_counter() - t0) > 10.0:
                            break
                else:
                    with client.stream("GET", cand.url) as resp:
                        if resp.status_code not in (200, 206):
                            return False, 0.0, 0, 0.0, host, f"HTTP {resp.status_code} от {host}"
                        for chunk in resp.iter_bytes(chunk_size=32768):
                            total += len(chunk)
                            if total >= TARGET_DOWNLOAD_BYTES or (time.perf_counter() - t0) > 10.0:
                                break

            elapsed = max(time.perf_counter() - t0, 0.001)
            mbps = (total * 8.0) / (elapsed * 1_000_000.0)
            ok = total >= 262_144 and mbps >= 0.4
            logger.info(
                "googlevideo probe (%s, hls=%s): bytes=%s elapsed=%.2fs speed=%.2f Mbps ok=%s",
                host,
                cand.is_hls,
                total,
                elapsed,
                mbps,
                ok,
            )
            err = "" if ok else f"Обрыв/низкая скорость ({total} байт, {mbps:.2f} Мбит/с)"
            return ok, mbps, total, elapsed, host, err
        except Exception as exc:
            elapsed = max(time.perf_counter() - t0, 0.001)
            mbps = (total * 8.0) / (elapsed * 1_000_000.0)
            logger.warning("googlevideo stream failed (%s) after %s bytes: %s", host, total, exc)
            return False, mbps, total, elapsed, host, f"googlevideo stall/error ({total} байт): {exc}"

    def run_deep_test(self) -> DeepTestResult:
        res = DeepTestResult()
        yt_ok, yt_status, yt_ms, yt_err = self._check_youtube_page()
        res.youtube_ok = yt_ok
        res.youtube_status = yt_status
        res.youtube_ms = yt_ms
        if not yt_ok:
            res.error = yt_err
            return res

        candidates, ext_err = self._extract_candidates()
        if not candidates:
            res.error = ext_err
            return res

        last_err = ""
        for cand in candidates:
            gv_ok, mbps, downloaded, elapsed, host, gv_err = self._measure_candidate(cand)
            res.stream_host = host
            res.googlevideo_ok = gv_ok
            res.googlevideo_speed_mbps = mbps
            res.downloaded_bytes = downloaded
            res.elapsed_sec = elapsed
            res.error = gv_err
            if gv_ok:
                return res
            last_err = gv_err

        res.error = last_err
        return res
