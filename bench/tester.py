from __future__ import annotations

import ipaddress
import json
import logging
import socket
import subprocess
import time
from dataclasses import dataclass, field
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

VIRTUAL_ADAPTER_KEYWORDS = (
    "wintun",
    "wireguard",
    "tap-",
    "tun",
    "happ",
    "hyper-v",
    "vethernet",
    "vmware",
    "virtualbox",
    "loopback",
    "bluetooth",
    "vpn",
    "nekobox",
    "sing-box",
    "xray",
)

# Standard Google AS15169 prefixes used by www.youtube.com
GOOGLE_YOUTUBE_PREFIXES = (
    ipaddress.ip_network("142.250.0.0/15"),
    ipaddress.ip_network("172.217.0.0/16"),
    ipaddress.ip_network("173.194.0.0/16"),
    ipaddress.ip_network("216.58.192.0/19"),
    ipaddress.ip_network("209.85.128.0/17"),
    ipaddress.ip_network("64.233.160.0/19"),
    ipaddress.ip_network("74.125.0.0/16"),
    ipaddress.ip_network("108.177.0.0/17"),
    ipaddress.ip_network("216.239.32.0/19"),
    ipaddress.ip_network("192.178.0.0/15"),
    ipaddress.ip_network("72.14.192.0/18"),
    ipaddress.ip_network("66.102.0.0/20"),
    ipaddress.ip_network("66.249.64.0/19"),
    ipaddress.ip_network("64.18.0.0/20"),
)

DOH_PROVIDERS = {
    "google": {
        "label": "Google DNS (8.8.8.8 / 8.8.4.4)",
        "servers": ["8.8.8.8", "8.8.4.4"],
        "template": "https://dns.google/dns-query",
        "probe_url": "https://8.8.8.8/resolve",
    },
    "cloudflare": {
        "label": "Cloudflare DNS (1.1.1.1 / 1.0.0.1)",
        "servers": ["1.1.1.1", "1.0.0.1"],
        "template": "https://cloudflare-dns.com/dns-query",
        "probe_url": "https://1.1.1.1/dns-query",
    },
}


@dataclass
class DnsDiagnostic:
    ok: bool = False
    system_ips: list[str] = field(default_factory=list)
    doh_ips: list[str] = field(default_factory=list)
    doh_provider: str = ""
    is_spoofed: bool = False
    error: str = ""


def query_doh_youtube(provider: str = "google", host: str = "www.youtube.com") -> tuple[bool, list[str], float]:
    """Query DoH server directly by IP (bypasses poisoned system DNS)."""
    cfg = DOH_PROVIDERS[provider]
    t0 = time.perf_counter()
    try:
        with httpx.Client(timeout=4.0, trust_env=False) as client:
            resp = client.get(
                cfg["probe_url"],
                params={"name": host, "type": "A"},
                headers={"Accept": "application/dns-json"},
            )
            if resp.status_code != 200:
                return False, [], 0.0
            data = resp.json()
            ips = [
                str(ans.get("data"))
                for ans in (data.get("Answer") or [])
                if ans.get("type") == 1 and ans.get("data")
            ]
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            if ips:
                logger.debug("DoH (%s) resolved %s -> %s in %.1fms", provider, host, ips, elapsed_ms)
                return True, ips, elapsed_ms
    except Exception as exc:
        logger.debug("DoH probe (%s) failed: %s", provider, exc)
    return False, [], 0.0


def probe_working_doh_provider(host: str = "www.youtube.com") -> tuple[str, list[str]] | None:
    """Return ('google' | 'cloudflare', doh_ips) for the first responsive DoH provider."""
    for provider in ("google", "cloudflare"):
        ok, ips, _ = query_doh_youtube(provider=provider, host=host)
        if ok and ips:
            return provider, ips
    return None


def _is_google_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if addr.version != 4:
        return False
    return any(addr in net for net in GOOGLE_YOUTUBE_PREFIXES)


def _is_local_or_bogus_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved or addr.is_unspecified:
        return True
    if addr.version == 4 and addr in ipaddress.ip_network("100.64.0.0/10"):
        return True
    return False


def _same_slash16(ip_a: str, ip_b: str) -> bool:
    try:
        a = ipaddress.ip_address(ip_a)
        b = ipaddress.ip_address(ip_b)
        if a.version != 4 or b.version != 4:
            return False
        return a.packed[:2] == b.packed[:2]
    except ValueError:
        return False


def _get_active_dns_servers_summary() -> str:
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
            parts = [f"{item.get('InterfaceAlias')}: {','.join(item.get('ServerAddresses') or [])}" for item in parsed]
            return "; ".join(parts)
    except Exception:
        pass
    return ""


def diagnose_youtube_dns(host: str = "www.youtube.com") -> DnsDiagnostic:
    """Resolve host via system DNS and cross-check against DoH to detect ISP DNS spoofing/hijacking."""
    diag = DnsDiagnostic()

    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        # Prefer IPv4 addresses for comparison, keep all for display
        ipv4s = sorted({info[4][0] for info in infos if info[0] == socket.AF_INET})
        all_ips = sorted({info[4][0] for info in infos})
        diag.system_ips = ipv4s or all_ips
    except socket.gaierror as exc:
        dns_details = _get_active_dns_servers_summary()
        diag.error = f"{exc}" + (f" | Активные DNS: {dns_details}" if dns_details else "")
        logger.error("System DNS failed for %s: %s", host, diag.error)
        return diag

    # Check if any system IP is obviously bogus/local (127.0.0.1, 192.168.x, 10.x, 100.64.x)
    if any(_is_local_or_bogus_ip(ip) for ip in diag.system_ips):
        doh_res = probe_working_doh_provider(host=host)
        if doh_res:
            diag.doh_provider, diag.doh_ips = doh_res
        diag.is_spoofed = True
        diag.ok = False
        diag.error = f"Подмена DNS (локальный/серый IP {', '.join(diag.system_ips)})"
        logger.warning("DNS spoof detected (local/bogus IP): %s", diag.system_ips)
        return diag

    # Fast path: if system returned valid Google AS15169 IPv4, DNS is genuine
    if any(_is_google_ip(ip) for ip in diag.system_ips):
        diag.ok = True
        logger.info("System DNS OK (verified Google IP) for %s -> %s", host, diag.system_ips)
        return diag

    # Non-Google IP (e.g., ISP blockpage like 91.215.188.193): cross-check via DoH
    doh_res = probe_working_doh_provider(host=host)
    if doh_res:
        diag.doh_provider, diag.doh_ips = doh_res
        if any(_same_slash16(sys_ip, doh_ip) for sys_ip in diag.system_ips for doh_ip in diag.doh_ips):
            diag.ok = True
            logger.info("System DNS OK (matched DoH /16) for %s -> %s", host, diag.system_ips)
            return diag

        diag.is_spoofed = True
        diag.ok = False
        diag.error = (
            f"Подмена DNS провайдером! Система вернула {', '.join(diag.system_ips)}, "
            f"а реальный IP через DoH ({diag.doh_provider}): {', '.join(diag.doh_ips[:2])}"
        )
        logger.warning("DNS spoofing detected! system=%s doh(%s)=%s", diag.system_ips, diag.doh_provider, diag.doh_ips)
        return diag

    # DoH probe unreachable (maybe offline or IPv6-only), trust system IP if non-bogus
    diag.ok = True
    logger.info("System DNS resolved %s -> %s (DoH cross-check unavailable)", host, diag.system_ips)
    return diag


def check_system_dns(host: str = "www.youtube.com") -> tuple[bool, list[str], str]:
    """Verify system DNS resolution (including ISP DNS spoofing check)."""
    diag = diagnose_youtube_dns(host=host)
    return diag.ok, diag.system_ips, diag.error


@dataclass
class NetworkAdapterInfo:
    alias: str
    description: str
    interface_index: int
    status: str


def detect_active_physical_adapter() -> NetworkAdapterInfo | None:
    """Detect the primary physical network adapter used for default internet routing."""
    ps_script = (
        "$ErrorActionPreference='SilentlyContinue';"
        "$routes = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 | "
        "Sort-Object { $_.RouteMetric + $_.InterfaceMetric };"
        "$adapters = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' };"
        "$result = @();"
        "foreach ($r in $routes) {"
        "  $a = $adapters | Where-Object { $_.ifIndex -eq $r.ifIndex } | Select-Object -First 1;"
        "  if ($a) { $result += @{alias=$a.Name; desc=$a.InterfaceDescription; idx=[int]$a.ifIndex; status=[string]$a.Status} }"
        "}"
        "if ($result.Count -eq 0) {"
        "  foreach ($a in $adapters) { $result += @{alias=$a.Name; desc=$a.InterfaceDescription; idx=[int]$a.ifIndex; status=[string]$a.Status} }"
        "}"
        "$result | ConvertTo-Json -Compress"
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
            return None
        parsed = json.loads(res.stdout.strip())
        if isinstance(parsed, dict):
            parsed = [parsed]

        for item in parsed:
            alias = str(item.get("alias") or "")
            desc = str(item.get("desc") or "")
            combined = f"{alias} {desc}".lower()
            if any(k in combined for k in VIRTUAL_ADAPTER_KEYWORDS):
                continue
            return NetworkAdapterInfo(
                alias=alias,
                description=desc,
                interface_index=int(item["idx"]),
                status=str(item.get("status") or "Up"),
            )
    except Exception as exc:
        logger.warning("Failed to detect active physical adapter: %s", exc)
    return None


def enable_windows_doh(adapter: NetworkAdapterInfo, provider: str = "google") -> tuple[bool, list[str]]:
    """Configure Windows 11 DNS-over-HTTPS (DoH) on the given physical adapter and flush cache."""
    cfg = DOH_PROVIDERS.get(provider, DOH_PROVIDERS["google"])
    servers = cfg["servers"]
    template = cfg["template"]
    logs: list[str] = []

    servers_ps = ",".join(f"'{s}'" for s in servers)
    ps_script = (
        "$ErrorActionPreference = 'Stop';"
        f"$idx = {adapter.interface_index};"
        f"$servers = @({servers_ps});"
        f"$tpl = '{template}';"
        "$hasDoh = [bool](Get-Command Set-DnsClientDohServerAddress -ErrorAction SilentlyContinue);"
        "$dohApplied = $false;"
        "if ($hasDoh) {"
        "  foreach ($s in $servers) {"
        "    try {"
        "      Set-DnsClientDohServerAddress -ServerAddress $s -DohTemplate $tpl -AllowFallbackToUdp $False -AutoUpgrade $True;"
        "      $dohApplied = $true"
        "    } catch {"
        "      try {"
        "        Add-DnsClientDohServerAddress -ServerAddress $s -DohTemplate $tpl -AllowFallbackToUdp $False -AutoUpgrade $True;"
        "        $dohApplied = $true"
        "      } catch {"
        "        & netsh.exe dns add encryption server=$s dohtemplate=$tpl autoupgrade=yes udpfallback=no | Out-Null;"
        "        if ($LASTEXITCODE -eq 0) { $dohApplied = $true }"
        "      }"
        "    }"
        "  }"
        "}"
        "Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses $servers;"
        "Clear-DnsClientCache;"
        "Write-Output ('DOH_APPLIED=' + $dohApplied)"
    )

    try:
        res = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command", ps_script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
        subprocess.run(["ipconfig.exe", "/flushdns"], capture_output=True, timeout=6)

        if res.returncode != 0:
            err = res.stderr.strip() or res.stdout.strip()
            logger.error("enable_windows_doh failed: %s", err)
            logs.append(f"Не удалось настроить DNS на '{adapter.alias}': {err}")
            return False, logs

        doh_applied = "DOH_APPLIED=True" in res.stdout
        logs.append(f"На '{adapter.alias}' установлены DNS: {', '.join(servers)}.")
        if doh_applied:
            logs.append(f"Шифрованный DNS (DoH) включён ({template}, без отката на UDP).")
        else:
            logs.append(
                "Встроенный DoH недоступен в этой версии Windows (вероятно Windows 10) — заданы чистые DNS без DoH.")
        logs.append("Кэш DNS Windows очищен.")
        logger.info("Configured DNS (%s, doh=%s) on %s", provider, doh_applied, adapter.alias)
        return True, logs
    except Exception as exc:
        logger.exception("enable_windows_doh exception: %s", exc)
        logs.append(f"Ошибка настройки DoH: {exc}")
        return False, logs


def heal_network_adapter(adapter: NetworkAdapterInfo) -> tuple[bool, list[str]]:
    """Flush DNS, reset leftover local VPN DNS (127.x/198.18.x/172.19.x) if present, and cycle adapter."""
    logs: list[str] = []

    try:
        subprocess.run(["ipconfig.exe", "/flushdns"], capture_output=True, timeout=6)
        logs.append("Кэш DNS Windows очищен (ipconfig /flushdns).")
    except Exception as exc:
        logs.append(f"Не удалось выполнить ipconfig /flushdns: {exc}")

    try:
        dns_res = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-Command",
                f"(Get-DnsClientServerAddress -InterfaceIndex {adapter.interface_index} -AddressFamily IPv4).ServerAddresses | ConvertTo-Json -Compress",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=6,
        )
        if dns_res.returncode == 0 and dns_res.stdout.strip():
            addrs = json.loads(dns_res.stdout.strip())
            if isinstance(addrs, str):
                addrs = [addrs]
            if any(a.startswith(("127.", "198.18.", "172.19.")) for a in (addrs or [])):
                subprocess.run(
                    [
                        "powershell.exe",
                        "-NoProfile",
                        "-Command",
                        f"Set-DnsClientServerAddress -InterfaceIndex {adapter.interface_index} -ResetServerAddresses",
                    ],
                    capture_output=True,
                    timeout=6,
                )
                logs.append(
                    f"На '{adapter.alias}' обнаружен зависший локальный DNS ({', '.join(addrs)}) — сброшен на DHCP.")
    except Exception as exc:
        logger.debug("DNS check/reset warning: %s", exc)

    escaped_alias = adapter.alias.replace("'", "''")
    try:
        dis = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command", f"Disable-NetAdapter -Name '{escaped_alias}' -Confirm:$false"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
        if dis.returncode != 0:
            err = dis.stderr.strip() or dis.stdout.strip()
            logs.append(f"Не удалось отключить '{adapter.alias}': {err}")
            return False, logs
        logs.append(f"Подключение '{adapter.alias}' отключено.")
        time.sleep(2.0)

        en = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command", f"Enable-NetAdapter -Name '{escaped_alias}' -Confirm:$false"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
        if en.returncode != 0:
            err = en.stderr.strip() or en.stdout.strip()
            logs.append(f"Не удалось включить '{adapter.alias}': {err}")
            return False, logs
        logs.append(f"Подключение '{adapter.alias}' включено, ожидаю сеть...")

        for _ in range(12):
            time.sleep(1.0)
            st_res = subprocess.run(
                ["powershell.exe", "-NoProfile", "-Command", f"(Get-NetAdapter -Name '{escaped_alias}').Status"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5,
            )
            if st_res.stdout.strip().lower() == "up":
                time.sleep(1.5)
                logs.append(f"Подключение '{adapter.alias}' снова активно.")
                return True, logs

        logs.append(f"Адаптер '{adapter.alias}' включён, но ещё получает IP-адрес.")
        return True, logs
    except Exception as exc:
        logger.exception("heal_network_adapter failed: %s", exc)
        logs.append(f"Ошибка перезапуска адаптера: {exc}")
        return False, logs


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
            None,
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
