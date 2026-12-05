# Install the gping multi-call CLI suite (gping, ghttp, gmtr, gtcp, gdns) on Windows.
#
#   irm https://raw.githubusercontent.com/LeaflowNET/gping/main/install.ps1 | iex
#
# Uninstall:
#
#   & ([scriptblock]::Create((irm https://raw.githubusercontent.com/LeaflowNET/gping/main/install.ps1))) -Uninstall
#
# Environment variables (useful with `iex`):
#   GPING_VERSION       Release tag to install (default: latest)
#   GPING_INSTALL_DIR   Target directory (default: %LOCALAPPDATA%\Programs\gping)
#   GPING_NO_LINKS      Set to 1 to skip creating ghttp/gmtr/gtcp/gdns aliases
#   GPING_NO_PATH       Set to 1 to skip adding InstallDir to user PATH
#   GPING_UNINSTALL     Set to 1 to uninstall
#   GPING_PURGE         Set to 1 to uninstall and also clear shared Leaflow credentials/config

param(
    [string]$Version = $env:GPING_VERSION,
    [string]$InstallDir = $(if ($env:GPING_INSTALL_DIR) { $env:GPING_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'Programs\gping' }),
    [switch]$NoLinks,
    [switch]$NoPath,
    [switch]$Uninstall,
    [switch]$Purge
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Disable per-chunk progress redraws (dramatically speeds up Invoke-WebRequest on Windows PowerShell 5.1).
$ProgressPreference = 'SilentlyContinue'

# Ensure TLS 1.2 is enabled on Windows PowerShell 5.1 / .NET Framework 4.x (required by github.com).
[Net.ServicePointManager]::SecurityProtocol =
    [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$Repo = 'LeaflowNET/gping'
$Binary = 'gping.exe'
$Aliases = @('ghttp', 'gmtr', 'gtcp', 'gdns')

if ($env:GPING_NO_LINKS -eq '1') { $NoLinks = $true }
if ($env:GPING_NO_PATH -eq '1') { $NoPath = $true }
if ($env:GPING_UNINSTALL -eq '1') { $Uninstall = $true }
if ($env:GPING_PURGE -eq '1') { $Purge = $true }
if ($Purge) { $Uninstall = $true }

function Stop-Install([string]$Message) {
    Write-Host "error: $Message" -ForegroundColor Red
    throw $Message
}

# Compatible with both Windows PowerShell 5.1 (.NET Framework) and PowerShell 7+.
# A 32-bit PowerShell host on 64-bit Windows reports x86 in PROCESSOR_ARCHITECTURE
# and stores the true OS architecture in PROCESSOR_ARCHITEW6432.
function Get-Architecture {
    $raw = $env:PROCESSOR_ARCHITEW6432
    if (-not $raw) { $raw = $env:PROCESSOR_ARCHITECTURE }
    if ($raw) { $raw = $raw.Trim().ToUpperInvariant() }

    switch ($raw) {
        'AMD64' { return 'amd64' }
        'X64'   { return 'amd64' }
        'ARM64' { return 'arm64' }
        'X86'   { Stop-Install '32-bit Windows is not supported; published releases are amd64 and arm64.' }
        default { Stop-Install "Unsupported architecture: $raw" }
    }
}

# Read HTTP 3xx Location header portably on both Windows PowerShell 5.1 and PowerShell 7+.
function Get-RedirectLocation([string]$Url) {
    $request = [Net.WebRequest]::Create($Url)
    $request.Method = 'HEAD'
    $request.AllowAutoRedirect = $false
    $request.Timeout = 30000
    $request.UserAgent = 'gping-installer'

    $response = $null
    try {
        $response = $request.GetResponse()
    } catch [Net.WebException] {
        $response = $_.Exception.Response
    } catch {
        return $null
    }

    if (-not $response) { return $null }

    try {
        return $response.Headers['Location']
    } finally {
        $response.Close()
    }
}

function Get-LatestVersionFromApi {
    try {
        $resp = Invoke-WebRequest -Uri "https://api.github.com/repos/$Repo/releases/latest" `
            -Headers @{ 'User-Agent' = 'gping-installer'; 'Accept' = 'application/vnd.github+json' } `
            -UseBasicParsing -ErrorAction Stop
        $parsed = $resp.Content | ConvertFrom-Json
        if ($parsed -and $parsed.PSObject.Properties['tag_name']) {
            return [string]$parsed.tag_name
        }
        return $null
    } catch {
        return $null
    }
}

# Prefer /releases/latest redirect to avoid the 60 req/hr unauthenticated GitHub API rate limit,
# falling back to the JSON API when a proxy strips redirects.
function Get-LatestVersion {
    $loc = Get-RedirectLocation "https://github.com/$Repo/releases/latest"
    if ($loc -is [array]) { $loc = $loc[0] }

    $tag = $null
    if ($loc) {
        $segments = @($loc.ToString().TrimEnd('/') -split '/')
        if ($segments.Count -gt 0) {
            $tag = $segments[$segments.Count - 1]
        }
    }

    if (-not $tag -or $tag -eq 'latest') {
        $tag = Get-LatestVersionFromApi
    }

    if (-not $tag -or $tag -eq 'latest') {
        Stop-Install (
            "cannot determine the latest version.`n" +
            "hint:  set `$env:GPING_VERSION = 'v0.3.2' (from https://github.com/$Repo/releases) and rerun."
        )
    }

    return $tag
}

function Get-Download([string]$Uri, [string]$OutFile) {
    try {
        Invoke-WebRequest -Uri $Uri -OutFile $OutFile -Headers @{ 'User-Agent' = 'gping-installer' } -UseBasicParsing
    } catch {
        Stop-Install "cannot download $Uri`n       $($_.Exception.Message)"
    }
}

function Add-ToUserPath([string]$Dir) {
    $current = [Environment]::GetEnvironmentVariable('Path', 'User')
    $norm = $Dir.TrimEnd('\')
    $entries = @()
    if ($current) {
        $entries = @($current -split ';' | Where-Object { $_ })
    }

    foreach ($entry in $entries) {
        if ($entry.TrimEnd('\') -ieq $norm) {
            # Ensure current session also includes it.
            $sessEntries = @($env:Path -split ';' | Where-Object { $_ })
            $inSession = $false
            foreach ($se in $sessEntries) {
                if ($se.TrimEnd('\') -ieq $norm) { $inSession = $true; break }
            }
            if (-not $inSession) {
                $env:Path = if ($env:Path) { "$env:Path;$Dir" } else { $Dir }
            }
            return $false
        }
    }

    $updated = (@($entries) + $Dir) -join ';'
    [Environment]::SetEnvironmentVariable('Path', $updated, 'User')
    $env:Path = if ($env:Path) { "$env:Path;$Dir" } else { $Dir }
    return $true
}

function Remove-FromUserPath([string]$Dir) {
    $current = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (-not $current) { return $false }

    $norm = $Dir.TrimEnd('\')
    $entries = @($current -split ';' | Where-Object { $_ })
    $kept = @($entries | Where-Object { $_.TrimEnd('\') -ine $norm })

    if ($kept.Count -eq $entries.Count) { return $false }

    [Environment]::SetEnvironmentVariable('Path', ($kept -join ';'), 'User')
    $env:Path = (@($env:Path -split ';' | Where-Object { $_ -and $_.TrimEnd('\') -ine $norm }) -join ';')
    return $true
}

if (-not $InstallDir) {
    Stop-Install 'Install directory could not be resolved; set $env:GPING_INSTALL_DIR and rerun.'
}

if ($Uninstall) {
    $bin = Join-Path $InstallDir $Binary
    foreach ($name in $Aliases) {
        foreach ($ext in @('.exe', '.cmd')) {
            $p = Join-Path $InstallDir ($name + $ext)
            if (Test-Path -LiteralPath $p) {
                Remove-Item -LiteralPath $p -Force
                Write-Host "removed $p"
            }
        }
    }

    $displaced = "$bin.old"
    if (Test-Path -LiteralPath $displaced) {
        Remove-Item -LiteralPath $displaced -Force -ErrorAction SilentlyContinue
    }

    if ($Purge -and (Test-Path -LiteralPath $bin)) {
        $prevPref = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            & $bin uninstall --yes --purge
        } finally {
            $ErrorActionPreference = $prevPref
        }
    } elseif (Test-Path -LiteralPath $bin) {
        try {
            Remove-Item -LiteralPath $bin -Force
            Write-Host "removed $bin"
        } catch {
            Stop-Install "cannot remove $bin; close any running gping process (check with: Get-Process gping)."
        }
    }

    if ((Test-Path -LiteralPath $InstallDir) -and (@(Get-ChildItem -LiteralPath $InstallDir -Force -ErrorAction SilentlyContinue).Count -eq 0)) {
        Remove-Item -LiteralPath $InstallDir -Force -ErrorAction SilentlyContinue
    }

    if (Remove-FromUserPath $InstallDir) {
        Write-Host "Removed $InstallDir from user PATH."
    }
    Write-Host 'Uninstalled gping CLI suite.'
    return
}

$arch = Get-Architecture

if (-not $Version) {
    $tag = Get-LatestVersion
} elseif ($Version.StartsWith('v')) {
    $tag = $Version
} else {
    $tag = "v$Version"
}

if ($tag -notmatch '^v[0-9][0-9A-Za-z._+-]*$' -or $tag.Contains('..')) {
    Stop-Install "Invalid release tag: $tag"
}

$ver = $tag.TrimStart('v')
$archive = "gping_${ver}_windows_${arch}.zip"
$baseUrl = "https://github.com/$Repo/releases/download/$tag"

$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ('gping-install-' + [System.Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null

try {
    $archivePath = Join-Path $tmpDir $archive
    $checksumsPath = Join-Path $tmpDir 'checksums.txt'
    $unpackDir = Join-Path $tmpDir 'unpacked'

    Write-Host "Downloading $archive ($tag)..."
    Get-Download "$baseUrl/$archive" $archivePath
    Get-Download "$baseUrl/checksums.txt" $checksumsPath

    $expected = $null
    foreach ($line in Get-Content -LiteralPath $checksumsPath) {
        $parts = @($line.Trim() -split '\s+' | Where-Object { $_ })
        if ($parts.Count -ge 2 -and $parts[1].TrimStart('*') -eq $archive) {
            $expected = $parts[0].ToLowerInvariant()
            break
        }
    }
    if (-not $expected) {
        Stop-Install "Checksum entry for $archive not found in checksums.txt."
    }

    $actual = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        Stop-Install "Checksum mismatch for $archive`n       expected $expected`n       got      $actual"
    }

    Expand-Archive -LiteralPath $archivePath -DestinationPath $unpackDir -Force
    $extracted = Join-Path $unpackDir $Binary
    if (-not (Test-Path -LiteralPath $extracted)) {
        Stop-Install "$Binary was not found inside $archive."
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null

    $destBin = Join-Path $InstallDir $Binary
    if (Test-Path -LiteralPath "$destBin.old") {
        Remove-Item -LiteralPath "$destBin.old" -Force -ErrorAction SilentlyContinue
    }
    try {
        Copy-Item -LiteralPath $extracted -Destination $destBin -Force
    } catch {
        Stop-Install "cannot write $destBin; close any running gping process (check with: Get-Process gping) and try again."
    }
    Write-Host "Installed $destBin"

    if (-not $NoLinks) {
        # Prefer symlinks (Developer Mode / elevated) or .cmd shims over NTFS hard links so
        # subsequent `gping update` atomic replacements automatically apply to every alias.
        $subMap = @{ ghttp = 'http'; gmtr = 'mtr'; gtcp = 'tcp'; gdns = 'dns' }
        foreach ($name in $Aliases) {
            $exeLink = Join-Path $InstallDir "$name.exe"
            $cmdShim = Join-Path $InstallDir "$name.cmd"
            Remove-Item -LiteralPath $exeLink -Force -ErrorAction SilentlyContinue
            Remove-Item -LiteralPath $cmdShim -Force -ErrorAction SilentlyContinue
            try {
                New-Item -ItemType SymbolicLink -Path $exeLink -Target $Binary -ErrorAction Stop | Out-Null
                Write-Host "linked $exeLink -> $Binary"
            } catch {
                $sub = $subMap[$name]
                Set-Content -LiteralPath $cmdShim -Value "@`"%~dp0$Binary`" $sub %*" -Encoding ASCII
                Write-Host "created shim $cmdShim"
            }
        }
    }

    $addedPath = $false
    if (-not $NoPath) {
        $addedPath = Add-ToUserPath $InstallDir
    }

    Write-Host ''
    if ($addedPath) {
        Write-Host "Added $InstallDir to user PATH (also active in this session)."
        Write-Host 'Open a new terminal for it to apply everywhere.'
    }
    Write-Host 'Run: gping 1.1.1.1   (self-update anytime with: gping update)'
} finally {
    Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
