param(
    [int]$Port = 17890,
    [string]$Shell = "git_bash",
    [string]$Cwd = (Get-Location).Path,
    [string]$Instance = "",
    [switch]$NoBrowser,
    [switch]$Release,
    [string]$Repo = "hushulin/chrome-win-terminal",
    [switch]$LocalBuild
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$TokenFile = Join-Path $env:USERPROFILE ".chrome-win-terminal\token"
$TrimmedInstance = if ($null -ne $Instance) { $Instance.Trim() } else { "" }
$InstanceQuery = if ([string]::IsNullOrWhiteSpace($TrimmedInstance)) {
    ""
} else {
    "?instance=$([System.Uri]::EscapeDataString($TrimmedInstance))"
}

function Open-BrowserUrl {
    param([string]$TargetUrl)

    $ChromeCandidates = @(
        "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
        "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
        "$env:LocalAppData\Google\Chrome\Application\chrome.exe"
    )
    $Chrome = $ChromeCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
    if ($Chrome) {
        Start-Process -FilePath $Chrome -ArgumentList @($TargetUrl)
    } else {
        Start-Process $TargetUrl
    }
}

function Test-DaemonHealthy {
    param([int]$TargetPort)

    try {
        $Resp = Invoke-RestMethod -Uri "http://127.0.0.1:$TargetPort/api/health" -TimeoutSec 2
        return [bool]($Resp -and $Resp.ok)
    } catch {
        return $false
    }
}

function Resolve-LatestReleaseBinary {
    param(
        [string]$RepoSlug,
        [string]$RootDir
    )

    $ApiUrl = "https://api.github.com/repos/$RepoSlug/releases/latest"
    $Headers = @{
        "User-Agent" = "chrome-win-terminal-launcher"
        "Accept"     = "application/vnd.github+json"
    }

    Write-Host "[chrome-win-terminal] Querying latest GitHub release ($RepoSlug)..." -ForegroundColor Cyan
    try {
        $ReleaseInfo = Invoke-RestMethod -Uri $ApiUrl -Headers $Headers -TimeoutSec 15
    } catch {
        throw "Failed to query latest GitHub release ($ApiUrl): $($_.Exception.Message). Refusing to fall back to a stale local binary. Use -LocalBuild to compile locally."
    }

    $LatestTag = [string]$ReleaseInfo.tag_name
    if ([string]::IsNullOrWhiteSpace($LatestTag)) {
        throw "GitHub latest release response did not contain a valid tag_name."
    }

    $Assets = @($ReleaseInfo.assets)
    if ($Assets.Count -eq 0) {
        throw "GitHub release '$LatestTag' has no downloadable assets."
    }

    # Prefer standalone Windows x86_64 exe; fall back to Windows x86_64 bundle zip.
    $Asset = $Assets | Where-Object { $_.name -match '^term-daemon(-windows-x86_64)?\.exe$' } | Select-Object -First 1
    $IsZip = $false
    if (-not $Asset) {
        $Asset = $Assets | Where-Object { $_.name -match '^chrome-win-terminal-.*-windows-x86_64\.zip$' } | Select-Object -First 1
        $IsZip = $true
    }
    if (-not $Asset -or [string]::IsNullOrWhiteSpace([string]$Asset.browser_download_url)) {
        $Names = ($Assets | ForEach-Object { $_.name }) -join ", "
        throw "No matching Windows x86_64 exe/zip asset found in release '$LatestTag'. Available assets: $Names"
    }

    $SafeTag = $LatestTag -replace '[^a-zA-Z0-9._-]', '_'
    $CacheDir = Join-Path $RootDir "target\releases\$SafeTag"
    $TargetExe = Join-Path $CacheDir "term-daemon.exe"
    $MetaFile = Join-Path $CacheDir ".asset"

    # Verify downloads against the release SHA256SUMS.txt, not just byte size:
    # size alone cannot detect a corrupted or substituted binary of equal length.
    $SumsAsset = $Assets | Where-Object { $_.name -eq "SHA256SUMS.txt" } | Select-Object -First 1
    if (-not $SumsAsset -or [string]::IsNullOrWhiteSpace([string]$SumsAsset.browser_download_url)) {
        throw "Release '$LatestTag' has no SHA256SUMS.txt asset; refusing to run an unverified binary. Use -LocalBuild to compile locally."
    }
    try {
        $SumsContent = (Invoke-WebRequest -Uri $SumsAsset.browser_download_url -Headers $Headers -TimeoutSec 30).Content
        # PowerShell 7 returns byte[] for application/octet-stream responses
        # (GitHub release assets); decode before parsing or no line matches.
        $SumsText = if ($SumsContent -is [byte[]]) {
            [System.Text.Encoding]::UTF8.GetString($SumsContent)
        } else {
            [string]$SumsContent
        }
    } catch {
        throw "Failed to download SHA256SUMS.txt for release '$LatestTag': $($_.Exception.Message)"
    }
    $ExpectedHash = $null
    foreach ($Line in ($SumsText -split "`r?`n")) {
        if ($Line -match '^([0-9a-fA-F]{64})\s+\*?(.+)$' -and $Matches[2].Trim() -eq $Asset.name) {
            $ExpectedHash = $Matches[1].ToLowerInvariant()
            break
        }
    }
    if (-not $ExpectedHash) {
        $Preview = ($SumsText -replace '\s+', ' ').Trim()
        if ($Preview.Length -gt 200) { $Preview = $Preview.Substring(0, 200) }
        throw "SHA256SUMS.txt for release '$LatestTag' has no entry for '$($Asset.name)'; refusing to run an unverified binary. Sums preview: $Preview"
    }
    $ExpectedMeta = "$LatestTag|$($Asset.name)|$($Asset.size)|$ExpectedHash"

    if ((Test-Path $TargetExe) -and (Get-Item $TargetExe).Length -gt 0 -and (Test-Path $MetaFile)) {
        $CachedMeta = (Get-Content -Raw $MetaFile).Trim()
        if ($CachedMeta -eq $ExpectedMeta) {
            # For the standalone exe the cached file is the asset itself, so its
            # hash must still match; a tampered cache falls through to re-download.
            if ($IsZip) {
                Write-Host "[chrome-win-terminal] Using verified cached release $LatestTag ($($Asset.name))" -ForegroundColor Green
                return $TargetExe
            }
            $CachedHash = (Get-FileHash -Algorithm SHA256 -Path $TargetExe).Hash.ToLowerInvariant()
            if ($CachedHash -eq $ExpectedHash) {
                Write-Host "[chrome-win-terminal] Using verified cached release $LatestTag ($($Asset.name))" -ForegroundColor Green
                return $TargetExe
            }
            Write-Host "[chrome-win-terminal] Cached binary hash mismatch; re-downloading $LatestTag." -ForegroundColor Yellow
        }
    }

    New-Item -ItemType Directory -Force -Path $CacheDir | Out-Null
    $TmpDownload = Join-Path $CacheDir "$($Asset.name).download"
    if (Test-Path $TmpDownload) { Remove-Item $TmpDownload -Force }

    Write-Host "[chrome-win-terminal] Downloading $($Asset.name) ($LatestTag)..." -ForegroundColor Cyan
    try {
        Invoke-WebRequest -Uri $Asset.browser_download_url -Headers $Headers -OutFile $TmpDownload -TimeoutSec 120
    } catch {
        if (Test-Path $TmpDownload) { Remove-Item $TmpDownload -Force }
        throw "Failed to download release asset '$($Asset.name)' from '$($Asset.browser_download_url)': $($_.Exception.Message)"
    }

    $DownloadedSize = (Get-Item $TmpDownload).Length
    if ($DownloadedSize -le 0) {
        Remove-Item $TmpDownload -Force
        throw "Downloaded release asset '$($Asset.name)' is empty (0 bytes)."
    }
    if ($Asset.size -and $DownloadedSize -ne [long]$Asset.size) {
        Remove-Item $TmpDownload -Force
        throw "Downloaded size mismatch for '$($Asset.name)': expected $($Asset.size) bytes, got $DownloadedSize bytes."
    }
    $DownloadedHash = (Get-FileHash -Algorithm SHA256 -Path $TmpDownload).Hash.ToLowerInvariant()
    if ($DownloadedHash -ne $ExpectedHash) {
        Remove-Item $TmpDownload -Force
        throw "Downloaded SHA256 mismatch for '$($Asset.name)': expected $ExpectedHash, got $DownloadedHash. Refusing to run it."
    }

    if ($IsZip) {
        $ExtractDir = Join-Path $CacheDir "extract_tmp"
        if (Test-Path $ExtractDir) { Remove-Item $ExtractDir -Recurse -Force }
        try {
            Expand-Archive -Path $TmpDownload -DestinationPath $ExtractDir -Force
            $ExtractedExe = Get-ChildItem -Path $ExtractDir -Filter "term-daemon.exe" -Recurse -File | Select-Object -First 1
            if (-not $ExtractedExe -or $ExtractedExe.Length -le 0) {
                throw "Archive '$($Asset.name)' did not contain a non-empty term-daemon.exe."
            }
            Move-Item -Path $ExtractedExe.FullName -Destination $TargetExe -Force
        } finally {
            if (Test-Path $ExtractDir) { Remove-Item $ExtractDir -Recurse -Force }
            if (Test-Path $TmpDownload) { Remove-Item $TmpDownload -Force }
        }
    } else {
        Move-Item -Path $TmpDownload -Destination $TargetExe -Force
    }

    if (-not (Test-Path $TargetExe) -or (Get-Item $TargetExe).Length -le 0) {
        throw "Prepared binary is missing or empty at: $TargetExe"
    }
    Set-Content -Path $MetaFile -Value $ExpectedMeta -Encoding Ascii
    Write-Host "[chrome-win-terminal] Ready release binary: $TargetExe ($LatestTag)" -ForegroundColor Green
    return $TargetExe
}

if (Test-DaemonHealthy -TargetPort $Port) {
    if (-not (Test-Path $TokenFile)) {
        Write-Error "Daemon is running on http://127.0.0.1:$Port, but token file was not found: $TokenFile"
        exit 1
    }
    $Token = (Get-Content -Raw $TokenFile).Trim()
    if ([string]::IsNullOrWhiteSpace($Token)) {
        Write-Error "Daemon is running on http://127.0.0.1:$Port, but token file is empty: $TokenFile"
        exit 1
    }

    $DisplayUrl = "http://127.0.0.1:$Port/$InstanceQuery"
    $Url = "http://127.0.0.1:$Port/$InstanceQuery#token=$Token"

    Write-Host "[chrome-win-terminal] Daemon already running on http://127.0.0.1:$Port; opening tab without restarting." -ForegroundColor Green
    Write-Host "[chrome-win-terminal] Target: $DisplayUrl" -ForegroundColor Cyan

    if (-not $NoBrowser) {
        Open-BrowserUrl -TargetUrl $Url
    }
    return
}

if ($LocalBuild) {
    $ProfileDir = if ($Release) { "release" } else { "debug" }
    $BinPath = if ($Release) {
        Join-Path $RepoRoot "target\release\term-daemon.exe"
    } else {
        Join-Path $RepoRoot "target\debug\term-daemon.exe"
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
} else {
    $BinPath = Resolve-LatestReleaseBinary -RepoSlug $Repo -RootDir $RepoRoot
}

$WebDir = Join-Path $RepoRoot "web"

Write-Host "[chrome-win-terminal] Starting Rust ConPTY daemon on http://127.0.0.1:$Port ..." -ForegroundColor Green
$Proc = Start-Process -FilePath $BinPath `
    -ArgumentList @("--port", "$Port", "--web-dir", $WebDir, "--cwd", $Cwd, "--shell", $Shell) `
    -PassThru

# Wait for daemon health check
$Ready = $false
for ($i = 0; $i -lt 40; $i++) {
    Start-Sleep -Milliseconds 250
    if (Test-DaemonHealthy -TargetPort $Port) {
        $Ready = $true
        break
    }
}

if (-not $Ready) {
    Write-Error "Daemon failed to become healthy within 10s."
    exit 1
}

$Token = (Get-Content -Raw $TokenFile).Trim()
$Url = "http://127.0.0.1:$Port/$InstanceQuery#token=$Token"

Write-Host ""
Write-Host "Ready! Open in Chrome:" -ForegroundColor Yellow
Write-Host "  $Url" -ForegroundColor Cyan
Write-Host "Daemon PID: $($Proc.Id)"
Write-Host ""

if (-not $NoBrowser) {
    Open-BrowserUrl -TargetUrl $Url
}
