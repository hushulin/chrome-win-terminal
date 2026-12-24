param(
    [int]$Port = 17890,
    [string]$Shell = "git_bash",
    [string]$Cwd = (Get-Location).Path,
    [switch]$NoBrowser,
    [switch]$Release
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProfileDir = if ($Release) { "release" } else { "debug" }
$LocalExe = Join-Path $RepoRoot "term-daemon.exe"
$ReleaseExe = Join-Path $RepoRoot "target\release\term-daemon.exe"
$DebugExe = Join-Path $RepoRoot "target\debug\term-daemon.exe"

if (Test-Path $LocalExe) {
    $BinPath = $LocalExe
} elseif ($Release -or (Test-Path $ReleaseExe)) {
    $BinPath = $ReleaseExe
} else {
    $BinPath = $DebugExe
}

if (-not (Test-Path $BinPath)) {
    Write-Host "[chrome-win-terminal] Building term-daemon ($ProfileDir)..." -ForegroundColor Cyan
    $BuildCmd = if ($Release) { "cargo build -p term-daemon --release" } else { "cargo build -p term-daemon" }
    $VcVars = @(
        "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat",
        "C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat",
        "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
    ) | Where-Object { Test-Path $_ } | Select-Object -First 1

    Push-Location $RepoRoot
    try {
        if (-not (Get-Command link.exe -ErrorAction SilentlyContinue) -and $VcVars) {
            cmd /c "`"$VcVars`" && $BuildCmd"
        } else {
            Invoke-Expression $BuildCmd
        }
        if ($LASTEXITCODE -ne 0) {
            throw "Cargo build failed with exit code $LASTEXITCODE"
        }
    } finally {
        Pop-Location
    }
}

$WebDir = Join-Path $RepoRoot "web"
$TokenFile = Join-Path $env:USERPROFILE ".chrome-win-terminal\token"

Write-Host "[chrome-win-terminal] Starting Rust ConPTY daemon on http://127.0.0.1:$Port ..." -ForegroundColor Green
$Proc = Start-Process -FilePath $BinPath `
    -ArgumentList @("--port", "$Port", "--web-dir", $WebDir, "--cwd", $Cwd, "--shell", $Shell) `
    -PassThru

# Wait for daemon health check
$Ready = $false
for ($i = 0; $i -lt 40; $i++) {
    Start-Sleep -Milliseconds 250
    try {
        $resp = Invoke-RestMethod -Uri "http://127.0.0.1:$Port/api/health" -TimeoutSec 2
        if ($resp.ok) {
            $Ready = $true
            break
        }
    } catch {}
}

if (-not $Ready) {
    Write-Error "Daemon failed to become healthy within 10s."
    exit 1
}

$Token = (Get-Content -Raw $TokenFile).Trim()
$Url = "http://127.0.0.1:$Port/#token=$Token"

Write-Host ""
Write-Host "Ready! Open in Chrome:" -ForegroundColor Yellow
Write-Host "  $Url" -ForegroundColor Cyan
Write-Host "Daemon PID: $($Proc.Id)"
Write-Host ""

if (-not $NoBrowser) {
    $ChromeCandidates = @(
        "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
        "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
        "$env:LocalAppData\Google\Chrome\Application\chrome.exe"
    )
    $Chrome = $ChromeCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
    if ($Chrome) {
        Start-Process -FilePath $Chrome -ArgumentList @($Url)
    } else {
        Start-Process $Url
    }
}
