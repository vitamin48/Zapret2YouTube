[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$ProgressPreference = "SilentlyContinue"
$ErrorActionPreference = "Stop"

# === НАСТРОЙКИ РЕПОЗИТОРИЯ ===
$RepoOwner = "vitamin48"
$RepoName  = "Zapret2YouTube"
$Branch    = "main"
# =============================

$ScriptRawUrl  = "https://raw.githubusercontent.com/$RepoOwner/$RepoName/$Branch/install.ps1"
$RepoCommitApi = "https://api.github.com/repos/$RepoOwner/$RepoName/commits/$Branch"
$RepoZipUrl    = "https://github.com/$RepoOwner/$RepoName/archive/refs/heads/$Branch.zip"

$PythonEmbedUrl = "https://www.python.org/ftp/python/3.12.10/python-3.12.10-embed-amd64.zip"
$GetPipUrl      = "https://bootstrap.pypa.io/get-pip.py"

$AppDir        = Join-Path $env:LOCALAPPDATA "yt-zapret2"
$PyDir         = Join-Path $AppDir "py"
$PyExe         = Join-Path $PyDir "python.exe"
$CodeDir       = Join-Path $AppDir "app"
$LauncherCopy  = Join-Path $AppDir "launcher.ps1"
$AppCommitFile = Join-Path $AppDir ".app_commit"
$ReqHashFile   = Join-Path $AppDir ".req_hash"

function Download-FileWithProgress {
    param(
        [string]$Url,
        [string]$OutFile,
        [string]$Label
    )
    $req = [System.Net.HttpWebRequest]::Create($Url)
    $req.AllowAutoRedirect = $true
    $req.UserAgent = "Zapret2YouTube-Bootstrap"
    $req.Timeout = 20000
    $req.ReadWriteTimeout = 20000

    $resp = $null
    $inStream = $null
    $outStream = $null
    try {
        $resp = $req.GetResponse()
        $totalBytes = [long]$resp.ContentLength
        $inStream = $resp.GetResponseStream()
        $outStream = [System.IO.File]::Open($OutFile, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write)

        $buffer = New-Object byte[] 65536
        [long]$downloaded = 0
        $lastTick = 0

        while ($true) {
            $read = $inStream.Read($buffer, 0, $buffer.Length)
            if ($read -le 0) { break }
            $outStream.Write($buffer, 0, $read)
            $downloaded += $read

            $now = [Environment]::TickCount
            if (($now - $lastTick) -ge 120) {
                $lastTick = $now
                $dlMb = [math]::Round($downloaded / 1MB, 2)
                if ($totalBytes -gt 0) {
                    $pct = [int][math]::Min(100, ($downloaded * 100) / $totalBytes)
                    $totMb = [math]::Round($totalBytes / 1MB, 2)
                    $filled = [int][math]::Floor($pct / 5)
                    $bar = ("#" * $filled) + ("-" * (20 - $filled))
                    Write-Host ("`r[*] {0}: [{1}] {2,3}% ({3} / {4} MB)   " -f $Label, $bar, $pct, $dlMb, $totMb) -NoNewline -ForegroundColor Cyan
                } else {
                    Write-Host ("`r[*] {0}: скачано {1} MB...   " -f $Label, $dlMb) -NoNewline -ForegroundColor Cyan
                }
            }
        }

        $finalMb = [math]::Round($downloaded / 1MB, 2)
        if ($totalBytes -gt 0) {
            $totMb = [math]::Round($totalBytes / 1MB, 2)
            Write-Host ("`r[OK] {0}: [####################] 100% ({1} / {2} MB)   " -f $Label, $finalMb, $totMb) -ForegroundColor Green
        } else {
            Write-Host ("`r[OK] {0}: скачано {1} MB.                " -f $Label, $finalMb) -ForegroundColor Green
        }
    } finally {
        if ($outStream) { $outStream.Dispose() }
        if ($inStream)  { $inStream.Dispose() }
        if ($resp)      { $resp.Dispose() }
    }
}

# 1. Проверка прав администратора (если нет — перезапускаем через UAC, поддерживая локальный запуск)
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "[*] Запрашиваю права администратора (UAC)..." -ForegroundColor Yellow
    if ($PSCommandPath -and (Test-Path $PSCommandPath)) {
        Start-Process powershell.exe -Verb RunAs -ArgumentList @(
            "-NoExit",
            "-ExecutionPolicy", "Bypass",
            "-File", "`"$PSCommandPath`""
        )
    } else {
        Start-Process powershell.exe -Verb RunAs -ArgumentList @(
            "-NoExit",
            "-ExecutionPolicy", "Bypass",
            "-Command", "irm '$ScriptRawUrl' | iex"
        )
    }
    return
}

# 2. Быстрая проверка Smart App Control ДО скачивания
try {
    $sacVal = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy" -Name "VerifiedAndReputablePolicyState" -ErrorAction SilentlyContinue).VerifiedAndReputablePolicyState
    if ($sacVal -eq 1) {
        Write-Host ""
        Write-Host "=================================================================" -ForegroundColor Red
        Write-Host "  ВНИМАНИЕ: Включён Smart App Control!                          " -ForegroundColor Red
        Write-Host "=================================================================" -ForegroundColor Red
        Write-Host "  Он заблокирует запуск winws2.exe и deno.exe." -ForegroundColor Yellow
        Write-Host "  Отключите его: Безопасность Windows -> Управление приложениями" -ForegroundColor White
        Write-Host "  и браузером -> Параметры интеллектуального управления -> Выкл." -ForegroundColor White
        Write-Host "=================================================================" -ForegroundColor Red
        $ans = Read-Host "Открыть настройки сейчас? [y/n] (n - продолжить без отключения)"
        if ($ans -match '^(y|д)') {
            Start-Process "windowsdefender://appbrowser"
            return
        }
    }
} catch {}

if (-not (Test-Path $AppDir)) {
    New-Item -ItemType Directory -Path $AppDir -Force | Out-Null
}

# 3. Установка официального портативного Python Embeddable (1 раз)
if (-not (Test-Path $PyExe)) {
    $pyZip = Join-Path $env:TEMP "python-embed.zip"
    Download-FileWithProgress -Url $PythonEmbedUrl -OutFile $pyZip -Label "Скачиваю портативный Python 3.12.10 (python.org)"
    Write-Host "[*] Распаковываю портативный Python..." -ForegroundColor Cyan
    New-Item -ItemType Directory -Path $PyDir -Force | Out-Null
    Expand-Archive -Path $pyZip -DestinationPath $PyDir -Force
    Remove-Item $pyZip -Force -ErrorAction SilentlyContinue

    $pthFile = Get-ChildItem -Path $PyDir -Filter "python*._pth" | Select-Object -First 1
    if ($pthFile) {
        $pthLines = Get-Content $pthFile.FullName | ForEach-Object {
            if ($_ -match '^#\s*import site') { "import site" } else { $_ }
        }
        $pthLines += "..\app"
        Set-Content -Path $pthFile.FullName -Value $pthLines -Encoding ASCII
    }

    $getPip = Join-Path $env:TEMP "get-pip.py"
    Download-FileWithProgress -Url $GetPipUrl -OutFile $getPip -Label "Скачиваю get-pip.py"
    Write-Host "[*] Устанавливаю pip..." -ForegroundColor Cyan
    & $PyExe $getPip --no-warn-script-location
    Remove-Item $getPip -Force -ErrorAction SilentlyContinue
}

# 4. Скачивание или быстрое обновление кода проекта с GitHub (с оффлайн-фолбэком)
$currentCommit = if (Test-Path $AppCommitFile) { (Get-Content $AppCommitFile -Raw).Trim() } else { "" }
$latestCommit = ""
$githubReachable = $true
try {
    $commitInfo = Invoke-RestMethod -Uri $RepoCommitApi -Headers @{ "User-Agent" = "Zapret2YouTube-Bootstrap" } -TimeoutSec 4
    $latestCommit = [string]$commitInfo.sha
} catch {
    $githubReachable = $false
    if (Test-Path (Join-Path $CodeDir "main.py")) {
        Write-Host "[!] GitHub недоступен — запускаю локальную версию." -ForegroundColor Yellow
    } else {
        Write-Host "[!] Не удалось проверить версию через API, пробую скачать архив..." -ForegroundColor Yellow
    }
}

$hasLocalMain = Test-Path (Join-Path $CodeDir "main.py")
$needAppUpdate = (-not $hasLocalMain) -or ($githubReachable -and $latestCommit -and $latestCommit -ne $currentCommit)

if ($needAppUpdate) {
    $repoZip = Join-Path $env:TEMP "yt-zapret2-repo.zip"
    $repoExtract = Join-Path $env:TEMP "yt-zapret2-repo-ex"
    if (Test-Path $repoExtract) { Remove-Item $repoExtract -Recurse -Force }

    try {
        Download-FileWithProgress -Url $RepoZipUrl -OutFile $repoZip -Label "Скачиваю код $RepoName"
        Write-Host "[*] Распаковываю файлы проекта..." -ForegroundColor Cyan
        Expand-Archive -Path $repoZip -DestinationPath $repoExtract -Force
        $rootFolder = Get-ChildItem -Path $repoExtract -Directory | Select-Object -First 1
        if (-not $rootFolder) { throw "Пустой архив репозитория." }

        if (Test-Path $CodeDir) { Remove-Item $CodeDir -Recurse -Force }
        Move-Item -Path $rootFolder.FullName -Destination $CodeDir
        if ($latestCommit) { Set-Content -Path $AppCommitFile -Value $latestCommit -NoNewline }
        Write-Host "[OK] Код проекта обновлён." -ForegroundColor Green
    } catch {
        if (-not $hasLocalMain) {
            Write-Host "[X] Не удалось скачать проект: $_" -ForegroundColor Red
            return
        }
        Write-Host "[!] Не удалось обновить код, запускаю локальную копию." -ForegroundColor Yellow
    } finally {
        Remove-Item $repoZip -Force -ErrorAction SilentlyContinue
        Remove-Item $repoExtract -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# Сохраняем локальную копию install.ps1 как launcher.ps1 для гибридного ярлыка
$repoInstaller = Join-Path $CodeDir "install.ps1"
if (Test-Path $repoInstaller) {
    try {
        Copy-Item -Path $repoInstaller -Destination $LauncherCopy -Force
    } catch {}
}

# 5. Установка/обновление Python-зависимостей при изменении requirements.txt
$reqFile = Join-Path $CodeDir "requirements.txt"
$reqHash = (Get-FileHash -Path $reqFile -Algorithm SHA256).Hash
$savedHash = if (Test-Path $ReqHashFile) { (Get-Content $ReqHashFile -Raw).Trim() } else { "" }

if ($reqHash -ne $savedHash) {
    Write-Host "[*] Устанавливаю Python-библиотеки (requirements.txt)..." -ForegroundColor Cyan
    & $PyExe -m pip install --upgrade --no-warn-script-location -r $reqFile
    Set-Content -Path $ReqHashFile -Value $reqHash -NoNewline
}

# 6. Очистка экрана и запуск приложения
Clear-Host
Set-Location $CodeDir
& $PyExe (Join-Path $CodeDir "main.py")