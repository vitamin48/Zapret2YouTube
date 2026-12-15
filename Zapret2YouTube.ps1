[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$ErrorActionPreference = "Stop"

# === НАСТРОЙТЕ ПОД СВОЙ GITHUB-РЕПОЗИТОРИЙ ===
$RepoOwner = "YOUR_GITHUB_USERNAME"
$RepoName  = "Zapret2YouTube"
$Branch    = "main"
# =============================================

$ScriptRawUrl = "https://raw.githubusercontent.com/$RepoOwner/$RepoName/$Branch/Zapret2YouTube.ps1"
$RepoCommitApi = "https://api.github.com/repos/$RepoOwner/$RepoName/commits/$Branch"
$RepoZipUrl = "https://github.com/$RepoOwner/$RepoName/archive/refs/heads/$Branch.zip"

$PythonEmbedUrl = "https://www.python.org/ftp/python/3.12.10/python-3.12.10-embed-amd64.zip"
$GetPipUrl = "https://bootstrap.pypa.io/get-pip.py"

$AppDir = Join-Path $env:LOCALAPPDATA "yt-zapret2"
$PyDir = Join-Path $AppDir "py"
$PyExe = Join-Path $PyDir "python.exe"
$CodeDir = Join-Path $AppDir "app"
$AppCommitFile = Join-Path $AppDir ".app_commit"
$ReqHashFile = Join-Path $AppDir ".req_hash"

if ($RepoOwner -eq "YOUR_GITHUB_USERNAME") {
    Write-Host "[!] Укажите ваш GitHub username в переменной `$RepoOwner внутри Zapret2YouTube.ps1!" -ForegroundColor Red
    return
}

# 1. Проверка прав администратора (если нет — перезапускаем через UAC)
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "[*] Запрашиваю права администратора (UAC)..." -ForegroundColor Yellow
    Start-Process powershell.exe -Verb RunAs -ArgumentList @(
        "-NoExit",
        "-ExecutionPolicy", "Bypass",
        "-Command", "irm '$ScriptRawUrl' | iex"
    )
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
    Write-Host "[*] Скачиваю портативный Python 3.12.10 (python.org)..." -ForegroundColor Cyan
    $pyZip = Join-Path $env:TEMP "python-embed.zip"
    Invoke-WebRequest -Uri $PythonEmbedUrl -OutFile $pyZip -UseBasicParsing
    New-Item -ItemType Directory -Path $PyDir -Force | Out-Null
    Expand-Archive -Path $pyZip -DestinationPath $PyDir -Force
    Remove-Item $pyZip -Force -ErrorAction SilentlyContinue

    # Включаем import site и доступ к папке app в python312._pth
    $pthFile = Get-ChildItem -Path $PyDir -Filter "python*._pth" | Select-Object -First 1
    if ($pthFile) {
        $pthLines = Get-Content $pthFile.FullName | ForEach-Object {
            if ($_ -match '^#\s*import site') { "import site" } else { $_ }
        }
        $pthLines += "..\app"
        Set-Content -Path $pthFile.FullName -Value $pthLines -Encoding ASCII
    }

    Write-Host "[*] Устанавливаю pip в портативный Python..." -ForegroundColor Cyan
    $getPip = Join-Path $env:TEMP "get-pip.py"
    Invoke-WebRequest -Uri $GetPipUrl -OutFile $getPip -UseBasicParsing
    & $PyExe $getPip --no-warn-script-location
    Remove-Item $getPip -Force -ErrorAction SilentlyContinue
}

# 4. Скачивание или обновление кода проекта с GitHub
$currentCommit = if (Test-Path $AppCommitFile) { (Get-Content $AppCommitFile -Raw).Trim() } else { "" }
$latestCommit = ""
try {
    $commitInfo = Invoke-RestMethod -Uri $RepoCommitApi -Headers @{ "User-Agent" = "Zapret2YouTube-Bootstrap" } -TimeoutSec 8
    $latestCommit = [string]$commitInfo.sha
} catch {
    Write-Host "[!] Не удалось проверить обновления репозитория (продолжаю)." -ForegroundColor Yellow
}

$needAppUpdate = (-not (Test-Path (Join-Path $CodeDir "main.py"))) -or ($latestCommit -and $latestCommit -ne $currentCommit)
if ($needAppUpdate) {
    Write-Host "[*] Скачиваю последнюю версию $RepoName..." -ForegroundColor Cyan
    $repoZip = Join-Path $env:TEMP "yt-zapret2-repo.zip"
    $repoExtract = Join-Path $env:TEMP "yt-zapret2-repo-ex"
    if (Test-Path $repoExtract) { Remove-Item $repoExtract -Recurse -Force }

    try {
        Invoke-WebRequest -Uri $RepoZipUrl -OutFile $repoZip -UseBasicParsing -TimeoutSec 30
        Expand-Archive -Path $repoZip -DestinationPath $repoExtract -Force
        $rootFolder = Get-ChildItem -Path $repoExtract -Directory | Select-Object -First 1
        if (-not $rootFolder) { throw "Пустой архив репозитория." }

        if (Test-Path $CodeDir) { Remove-Item $CodeDir -Recurse -Force }
        Move-Item -Path $rootFolder.FullName -Destination $CodeDir
        if ($latestCommit) { Set-Content -Path $AppCommitFile -Value $latestCommit -NoNewline }
        Write-Host "[OK] Код проекта обновлён." -ForegroundColor Green
    } catch {
        if (-not (Test-Path (Join-Path $CodeDir "main.py"))) {
            Write-Host "[X] Не удалось скачать проект: $_" -ForegroundColor Red
            return
        }
        Write-Host "[!] Не удалось обновить код, запускаю локальную копию." -ForegroundColor Yellow
    } finally {
        Remove-Item $repoZip -Force -ErrorAction SilentlyContinue
        Remove-Item $repoExtract -Recurse -Force -ErrorAction SilentlyContinue
    }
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

# 6. Запуск приложения
Set-Location $CodeDir
& $PyExe (Join-Path $CodeDir "main.py")