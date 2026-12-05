param(
    [string]$Version = $env:GPING_VERSION,
    [string]$InstallDir = $(if ($env:GPING_INSTALL_DIR) { $env:GPING_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "Programs\gping" }),
    [switch]$NoLinks,
    [switch]$NoPath,
    [switch]$Uninstall,
    [switch]$Purge
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$Repo = "LeaflowNET/gping"
$Aliases = @("ghttp", "gmtr", "gtcp", "gdns")

if ($env:GPING_NO_LINKS -eq "1") { $NoLinks = $true }
if ($env:GPING_NO_PATH -eq "1") { $NoPath = $true }
if ($env:GPING_UNINSTALL -eq "1") { $Uninstall = $true }
if ($env:GPING_PURGE -eq "1") { $Purge = $true }

function Remove-FromUserPath([string]$Dir) {
    $current = [Environment]::GetEnvironmentVariable("Path", "User")
    if (-not $current) { return }
    $norm = $Dir.TrimEnd("\")
    $parts = $current.Split(";", [System.StringSplitOptions]::RemoveEmptyEntries) |
        Where-Object { $_.TrimEnd("\") -ine $norm }
    [Environment]::SetEnvironmentVariable("Path", ($parts -join ";"), "User")
}

if ($Uninstall) {
    $bin = Join-Path $InstallDir "gping.exe"
    foreach ($name in $Aliases) {
        foreach ($ext in @(".exe", ".cmd")) {
            $p = Join-Path $InstallDir ($name + $ext)
            if (Test-Path -LiteralPath $p) {
                Remove-Item -LiteralPath $p -Force
                Write-Host "removed $p"
            }
        }
    }
    if ($Purge -and (Test-Path -LiteralPath $bin)) {
        & $bin uninstall --yes --purge
    } elseif (Test-Path -LiteralPath $bin) {
        Remove-Item -LiteralPath $bin -Force
        Write-Host "removed $bin"
    }
    if ((Test-Path -LiteralPath $InstallDir) -and (@(Get-ChildItem -LiteralPath $InstallDir -Force).Count -eq 0)) {
        Remove-Item -LiteralPath $InstallDir -Force
    }
    Remove-FromUserPath $InstallDir
    Write-Host "Uninstalled gping CLI suite."
    exit 0
}

$arch = switch ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture) {
    "X64" { "amd64" }
    "Arm64" { "arm64" }
    default { throw "Unsupported architecture: $_" }
}

if (-not $Version) {
    $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ "User-Agent" = "gping-installer" }
    $tag = [string]$rel.tag_name
} elseif ($Version.StartsWith("v")) {
    $tag = $Version
} else {
    $tag = "v$Version"
}

if ($tag -notmatch '^v?[0-9A-Za-z._-]+$' -or $tag.Contains("..")) {
    throw "Invalid release tag: $tag"
}

$ver = $tag.TrimStart("v")
$archive = "gping_${ver}_windows_${arch}.zip"
$baseUrl = "https://github.com/$Repo/releases/download/$tag"

$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("gping-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null

try {
    $archivePath = Join-Path $tmpDir $archive
    $checksumsPath = Join-Path $tmpDir "checksums.txt"

    Write-Host "Downloading $archive ($tag)..."
    Invoke-WebRequest -Uri "$baseUrl/$archive" -OutFile $archivePath
    Invoke-WebRequest -Uri "$baseUrl/checksums.txt" -OutFile $checksumsPath

    $expected = $null
    foreach ($line in Get-Content -LiteralPath $checksumsPath) {
        $parts = $line.Trim() -split '\s+'
        if ($parts.Length -ge 2 -and ($parts[1] -eq $archive -or $parts[1] -eq "*$archive")) {
            $expected = $parts[0].ToLowerInvariant()
            break
        }
    }
    if (-not $expected) {
        throw "Checksum entry for $archive not found in checksums.txt"
    }

    $actual = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        throw "Checksum mismatch for $archive (expected $expected, got $actual)"
    }

    Expand-Archive -LiteralPath $archivePath -DestinationPath $tmpDir -Force
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null

    $destBin = Join-Path $InstallDir "gping.exe"
    Copy-Item -LiteralPath (Join-Path $tmpDir "gping.exe") -Destination $destBin -Force
    Write-Host "Installed $destBin"

    if (-not $NoLinks) {
        $subMap = @{ ghttp = "http"; gmtr = "mtr"; gtcp = "tcp"; gdns = "dns" }
        foreach ($name in $Aliases) {
            $exeLink = Join-Path $InstallDir "$name.exe"
            $cmdShim = Join-Path $InstallDir "$name.cmd"
            Remove-Item -LiteralPath $exeLink -Force -ErrorAction SilentlyContinue
            Remove-Item -LiteralPath $cmdShim -Force -ErrorAction SilentlyContinue
            try {
                New-Item -ItemType HardLink -Path $exeLink -Target $destBin | Out-Null
                Write-Host "linked $exeLink -> gping.exe"
            } catch {
                $sub = $subMap[$name]
                Set-Content -LiteralPath $cmdShim -Value "@`"%~dp0gping.exe`" $sub %*" -Encoding ASCII
                Write-Host "created shim $cmdShim"
            }
        }
    }

    if (-not $NoPath) {
        $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
        $norm = $InstallDir.TrimEnd("\")
        $entries = if ($userPath) { $userPath.Split(";", [System.StringSplitOptions]::RemoveEmptyEntries) } else { @() }
        if (-not ($entries | Where-Object { $_.TrimEnd("\") -ieq $norm })) {
            $nextPath = if ($userPath) { "$userPath;$InstallDir" } else { $InstallDir }
            [Environment]::SetEnvironmentVariable("Path", $nextPath, "User")
            Write-Host "Added $InstallDir to user PATH. Restart your terminal to pick it up."
        }
    }
} finally {
    Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
