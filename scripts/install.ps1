#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$Version = $(if ($env:GAG_VERSION) { $env:GAG_VERSION } else { "latest" }),
    [string]$InstallDir = $(if ($env:GAG_INSTALL_DIR) { $env:GAG_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "gag\bin" }),
    [string]$BaseUrl = $(if ($env:GAG_BIN_BASE) { $env:GAG_BIN_BASE } else { "https://github.com/peter061112/gag/releases/download" }),
    [switch]$NoAlias,
    [switch]$ForceAlias
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Test-AllowedUrl {
    param([Parameter(Mandatory = $true)][string]$Url)
    if ($Url -match '^https://' -or $Url -match '^file://' -or $Url -match '^http://(127\.0\.0\.1|localhost)(:|/|$)') {
        return
    }
    throw "Refusing insecure or unsupported download URL: $Url (HTTPS required)"
}

function Resolve-ReleaseTag {
    param([string]$RequestedVersion)
    if ($RequestedVersion -ne "latest") {
        return $RequestedVersion
    }
    $release = Invoke-RestMethod -Uri "https://api.github.com/repos/peter061112/gag/releases/latest" -Headers @{ "User-Agent" = "gag-installer" }
    if (-not $release.tag_name) {
        throw "Failed to resolve latest release tag; specify -Version explicitly."
    }
    return [string]$release.tag_name
}

function Test-IsGagCommand {
    param(
        [string]$CandidatePath,
        [string]$InstalledExe
    )
    if (-not $CandidatePath -or -not (Test-Path -LiteralPath $CandidatePath)) {
        return $false
    }
    if ($CandidatePath -ieq $InstalledExe) {
        return $true
    }
    if ($CandidatePath -match '\.cmd$') {
        $content = Get-Content -LiteralPath $CandidatePath -Raw -ErrorAction SilentlyContinue
        if ($content -and $content -match 'gag\.exe') {
            return $true
        }
    }
    try {
        $out = & $CandidatePath --version 2>$null
        if ($LASTEXITCODE -eq 0 -and ($out -join "`n") -match '^gag\s+') {
            return $true
        }
    } catch {
        return $false
    }
    return $false
}

$archRaw = $env:PROCESSOR_ARCHITECTURE
switch -Regex ($archRaw) {
    '^(AMD64|X64)$' { $arch = "amd64" }
    default { throw "Unsupported Windows architecture: $archRaw" }
}

$trimmedBase = $BaseUrl.TrimEnd('/')
Test-AllowedUrl -Url $trimmedBase

$tag = Resolve-ReleaseTag -RequestedVersion $Version
$archiveVersion = $tag.TrimStart('v')
$archiveName = "gag_${archiveVersion}_windows_${arch}.zip"

if ($trimmedBase -match 'releases/download$') {
    $releaseBase = "$trimmedBase/$tag"
} else {
    $releaseBase = $trimmedBase
}

$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("gag-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null

try {
    $archivePath = Join-Path $tmpDir $archiveName
    $sumsPath = Join-Path $tmpDir "SHA256SUMS"

    $archiveUrl = "$releaseBase/$archiveName"
    $sumsUrl = "$releaseBase/SHA256SUMS"
    Test-AllowedUrl -Url $archiveUrl
    Test-AllowedUrl -Url $sumsUrl

    Write-Host "Downloading $archiveName from $releaseBase"
    Invoke-WebRequest -Uri $archiveUrl -OutFile $archivePath -UseBasicParsing
    Invoke-WebRequest -Uri $sumsUrl -OutFile $sumsPath -UseBasicParsing

    $expectedSha = $null
    foreach ($line in (Get-Content -LiteralPath $sumsPath)) {
        if ($line -match '^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$') {
            if ($Matches[2] -eq $archiveName) {
                $expectedSha = $Matches[1].ToLowerInvariant()
                break
            }
        }
    }
    if (-not $expectedSha) {
        throw "$archiveName not found in SHA256SUMS"
    }

    $actualSha = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualSha -ne $expectedSha) {
        throw "SHA-256 mismatch for $archiveName (expected $expectedSha, got $actualSha)"
    }
    Write-Host "Verified SHA-256 ($actualSha)"

    $extractDir = Join-Path $tmpDir "extract"
    Expand-Archive -LiteralPath $archivePath -DestinationPath $extractDir -Force

    $stagedExe = Join-Path $extractDir "gag.exe"
    if (-not (Test-Path -LiteralPath $stagedExe)) {
        throw "Extracted archive did not contain gag.exe"
    }

    $stagedVersion = & $stagedExe --version
    if ($LASTEXITCODE -ne 0) {
        throw "Staged binary self-check failed with exit code $LASTEXITCODE"
    }
    Write-Host "Staged binary verified: $stagedVersion"

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $installExe = Join-Path $InstallDir "gag.exe"
    $tempDest = Join-Path $InstallDir (".gag.exe.tmp." + $PID)
    Copy-Item -LiteralPath $stagedExe -Destination $tempDest -Force
    Move-Item -LiteralPath $tempDest -Destination $installExe -Force
    Write-Host "Installed $installExe"

    if (-not $NoAlias) {
        $aliasCmd = Join-Path $InstallDir "g.cmd"
        $existingCmd = Get-Command g -ErrorAction SilentlyContinue
        $existingPath = if ($existingCmd -and $existingCmd.Source) { $existingCmd.Source } else { $null }

        $collision = $false
        if ((Test-Path -LiteralPath $aliasCmd) -and -not (Test-IsGagCommand -CandidatePath $aliasCmd -InstalledExe $installExe)) {
            $collision = $true
            $collisionTarget = $aliasCmd
        } elseif ($existingPath -and -not (Test-IsGagCommand -CandidatePath $existingPath -InstalledExe $installExe)) {
            $collision = $true
            $collisionTarget = $existingPath
        }

        if ($collision -and -not $ForceAlias) {
            Write-Warning "Command 'g' already exists at $collisionTarget and is not gag; skipping 'g' alias (pass -ForceAlias to override)."
        } else {
            "@echo off`r`n`"%~dp0gag.exe`" %*`r`n" | Set-Content -LiteralPath $aliasCmd -Encoding ASCII -NoNewline
            Write-Host "Configured alias wrapper $aliasCmd"
        }
    } else {
        Write-Host "Skipping 'g' alias (-NoAlias)"
    }

    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $segments = if ($userPath) { $userPath -split ';' } else { @() }
    if (-not ($segments | Where-Object { $_ -ieq $InstallDir })) {
        $newPath = if ($userPath) { "$userPath;$InstallDir" } else { $InstallDir }
        [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
        Write-Host "Added $InstallDir to user PATH (restart your terminal to take effect)."
    }
} finally {
    if (Test-Path -LiteralPath $tmpDir) {
        Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
