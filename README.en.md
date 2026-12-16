[🇷🇺 Русский](README.md) | [🇬🇧 English](README.en.md)

# 🚀 Zapret2YouTube

Automated DPI-bypass strategy picker and service manager **strictly for YouTube** on Windows 10/11, powered by **`bol-van/zapret2` (`winws2.exe`)** with deep real-stream verification (`googlevideo.com` via `yt-dlp` + `Deno`).

---

## ⚡ Quick Start (One-Line Command)

Open **PowerShell** on Windows and run (use the copy button in the top-right corner):

```powershell
irm https://raw.githubusercontent.com/vitamin48/Zapret2YouTube/main/install.ps1 | iex
```

<details>
<summary>Alternative launch via Win + R</summary>

Press `Win + R`, paste the command below, and hit `Enter`:

```text
powershell -NoExit -ExecutionPolicy Bypass -Command "irm 'https://raw.githubusercontent.com/vitamin48/Zapret2YouTube/main/install.ps1' | iex"
```

</details>

---

## How It Works

1. Automatically requests Administrator privileges (**UAC**, required for the `WinDivert` kernel driver).
2. Deploys official portable **Python 3.12 Embeddable** into `%LOCALAPPDATA%\yt-zapret2\py\` (no system-wide installation or `PATH` pollution).
3. Downloads the project, official `bol-van/zapret-win-bundle`, and `Deno` JS runtime (used by `yt-dlp` to verify real `googlevideo.com` video stream speed).
4. Presents the start menu:
   * **`[1]` Automatic Setup (Recommended)** — step-by-step guided wizard covering Windows protection checks, DNS verification, benchmarking all strategies, desktop/Start Menu shortcut creation, and optional Windows Service installation.
   * **`[2]` Manual Setup** — full toolkit for advanced users (catalog benchmark, official `blockcheck2`, `circular` Lua orchestrator, logs, Windows security, service & shortcut management).
   * **`[3]` Diagnostics** — checks whether the currently saved or running strategy actually works, verifies DNS integrity, and offers one-click recovery if broken.

---

## Key Features

* **Strict YouTube Scope:** only domains listed in `config/domains.txt` (`youtube.com`, `googlevideo.com`, `ytimg.com`, `youtu.be`, etc.) are processed; banking, gaming, and other traffic remain untouched.
* **Three Bypass Approaches:**
  1. Deep catalog benchmark (`YouTube WS / wssize`, `Fake TLS`, `HostFakeSplit`, `SynData`, `MultiDisorder`, etc.) ranked by real `googlevideo.com` download throughput in Mbps.
  2. Official `blockcheck2.sh` deep channel analysis via Cygwin.
  3. Built-in `zapret2` Lua `circular` orchestrator (automatic per-host strategy fallback on the fly).
* **Built-in Safeguards:**
  * **DNS Spoofing Detector:** cross-checks system DNS against DoH (`8.8.8.8` / `1.1.1.1`) and can automatically configure encrypted **DNS-over-HTTPS (DoH)** on the active Windows 11 physical adapter.
  * **Competitor & VPN Guard:** warns if a VPN client (e.g., `Happ`) is running and offers to cleanly stop conflicting DPI tools/services (`winws`, `GoodbyeDPI`, `Zapret2UI`).
  * **Windows Security Helper:** detects **Smart App Control** state and helps add `%LOCALAPPDATA%\yt-zapret2` to Windows Defender exclusions before downloading the bundle.
* **Persistent Service, Shortcuts & Clean Uninstall:** installs as a background Windows Service (`yt-zapret2`), creates elevated Desktop & Start Menu shortcuts (hybrid launcher with offline fallback), and cleanly removes everything (service, `WinDivert` driver, Defender exclusion, shortcuts, and all files) on uninstall.
* **Detailed Diagnostic Logging:** rotating logs at `%LOCALAPPDATA%\yt-zapret2\logs\yt-zapret2.log` plus `winws2_debug.log`.

---

## Requirements (Windows 10 / 11)

* **Windows 11 — Smart App Control:** if *Smart App Control* is enabled, Windows will block unsigned binaries (`winws2.exe`, `deno.exe`). The launcher checks this at startup and guides you to turn it off (*Windows Security → App & browser control → Smart App Control settings*).
* **Windows 10:** lacks OS-level DoH; if your ISP hijacks DNS, enable *Secure DNS (DoH)* in your browser settings alongside the adapter DNS applied by the script.
* **Disable any VPN** (including `Happ`) before running strategy benchmarks so tests measure your real ISP connection.