<#
.SYNOPSIS
  Install the standalone anvil-rs binary from GitHub Releases.

.DESCRIPTION
  Downloads the Windows x86_64 release archive and SHA256SUMS.txt, verifies the
  SHA-256 digest before extracting, installs anvil-rs.exe into InstallDir, and
  checks that the installed binary runs.
#>
[CmdletBinding()]
param(
  [string]$Version = $(if ($env:ANVIL_RS_VERSION) { $env:ANVIL_RS_VERSION } else { 'latest' }),
  [string]$InstallDir = $(if ($env:ANVIL_RS_INSTALL_DIR) { $env:ANVIL_RS_INSTALL_DIR } else { Join-Path $HOME '.local\bin' }),
  [string]$Repo = $(if ($env:ANVIL_RS_REPO) { $env:ANVIL_RS_REPO } else { 'fakoli/anvil-state-rs' }),
  [string]$BaseUrl = $(if ($env:ANVIL_RS_BASE_URL) { $env:ANVIL_RS_BASE_URL } else { '' })
)

& {
  $ErrorActionPreference = 'Stop'
  Set-StrictMode -Version Latest

  try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
  } catch {
  }

  if ([System.Environment]::Is64BitOperatingSystem -eq $false) {
    throw 'Unsupported platform: anvil-rs requires 64-bit Windows (x86_64-pc-windows-msvc).'
  }

  $arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
  if ($arch -notin @('AMD64', 'X64')) {
    throw "Unsupported architecture '$arch'. Only x86_64-pc-windows-msvc prebuilt binaries are published; build from source with cargo install."
  }

  if ($Version -eq 'latest') {
    if ($BaseUrl) {
      throw "BaseUrl (-BaseUrl / ANVIL_RS_BASE_URL) requires an explicit Version (not 'latest')."
    }
    $apiUrl = "https://api.github.com/repos/$Repo/releases/latest"
    $tag = ''
    try {
      $release = Invoke-RestMethod -Uri $apiUrl -Headers @{ Accept = 'application/vnd.github+json'; 'User-Agent' = 'anvil-rs-installer' }
      $tag = [string]$release.tag_name
    } catch {
      $tag = ''
    }
    if ([string]::IsNullOrWhiteSpace($tag)) {
      try {
        $resp = Invoke-WebRequest -Uri "https://github.com/$Repo/releases/latest" -Method Head -Headers @{ 'User-Agent' = 'anvil-rs-installer' } -UseBasicParsing
        $finalUri = if ($resp.BaseResponse.PSObject.Properties['ResponseUri'] -and $resp.BaseResponse.ResponseUri) {
          [string]$resp.BaseResponse.ResponseUri.AbsoluteUri
        } elseif ($resp.BaseResponse.PSObject.Properties['RequestMessage'] -and $resp.BaseResponse.RequestMessage) {
          [string]$resp.BaseResponse.RequestMessage.RequestUri.AbsoluteUri
        } else {
          ''
        }
        if ($finalUri -match '/releases/tag/([^/?#]+)') {
          $tag = $Matches[1]
        }
      } catch {
        $tag = ''
      }
    }
    if ([string]::IsNullOrWhiteSpace($tag)) {
      throw "Could not resolve latest release tag from $apiUrl or https://github.com/$Repo/releases/latest"
    }
  } elseif ($Version.StartsWith('v')) {
    $tag = $Version
  } else {
    $tag = "v$Version"
  }

  $versionNoV = $tag.Substring(1)
  if ([string]::IsNullOrWhiteSpace($versionNoV) -or $versionNoV.Contains('/') -or $versionNoV.Contains('\') -or $versionNoV.Contains('..')) {
    throw "Invalid release version: $tag"
  }

  $target = 'x86_64-pc-windows-msvc'
  $archive = "anvil-rs-$versionNoV-$target.zip"
  $downloadBase = if ($BaseUrl) { $BaseUrl.TrimEnd('/') } else { "https://github.com/$Repo/releases/download/$tag" }

  $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("anvil-rs-install-" + [System.Guid]::NewGuid().ToString('N'))
  $tmpDest = $null
  New-Item -ItemType Directory -Path $tempDir -Force | Out-Null

  try {
    $archivePath = Join-Path $tempDir $archive
    $sumsPath = Join-Path $tempDir 'SHA256SUMS.txt'

    Write-Host "Downloading $archive ($tag)..."
    Invoke-WebRequest -Uri "$downloadBase/$archive" -OutFile $archivePath -UseBasicParsing
    Invoke-WebRequest -Uri "$downloadBase/SHA256SUMS.txt" -OutFile $sumsPath -UseBasicParsing

    $expectedSha = $null
    foreach ($line in Get-Content -Path $sumsPath) {
      $trimmed = $line.Trim()
      if (-not $trimmed) { continue }
      $parts = $trimmed -split '\s+', 2
      if ($parts.Length -eq 2) {
        $candidate = $parts[1].TrimStart('*')
        if ($candidate -eq $archive) {
          $expectedSha = $parts[0].ToLowerInvariant()
          break
        }
      }
    }

    if (-not $expectedSha) {
      throw "Checksum entry for $archive not found in SHA256SUMS.txt"
    }

    $actualSha = (Get-FileHash -Algorithm SHA256 -Path $archivePath).Hash.ToLowerInvariant()
    if ($actualSha -ne $expectedSha) {
      throw "SHA-256 checksum mismatch for $archive (expected $expectedSha, got $actualSha)"
    }

    $extractDir = Join-Path $tempDir 'extract'
    Expand-Archive -Path $archivePath -DestinationPath $extractDir -Force

    $extractedBin = Join-Path (Join-Path $extractDir "anvil-rs-$versionNoV-$target") 'anvil-rs.exe'
    if (-not (Test-Path -LiteralPath $extractedBin -PathType Leaf)) {
      throw "Expected binary not found inside archive: anvil-rs-$versionNoV-$target\anvil-rs.exe"
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $destPath = Join-Path $InstallDir 'anvil-rs.exe'
    $tmpDest = Join-Path $InstallDir (".anvil-rs.exe.tmp." + [System.Guid]::NewGuid().ToString('N'))
    Copy-Item -LiteralPath $extractedBin -Destination $tmpDest -Force
    Move-Item -LiteralPath $tmpDest -Destination $destPath -Force
    $tmpDest = $null

    $installedVersion = & $destPath --version
    if ($LASTEXITCODE -ne 0) {
      throw "Installed binary verification failed ($destPath --version exited with code $LASTEXITCODE)"
    }
    Write-Host "Installed $installedVersion to $destPath"

    $pathEntries = ($env:PATH -split ';') | ForEach-Object { $_.TrimEnd('\') }
    $normalizedDir = $InstallDir.TrimEnd('\')
    if ($pathEntries -notcontains $normalizedDir) {
      $escapedDir = $InstallDir.Replace("'", "''")
      Write-Host "Note: $InstallDir is not on your PATH. Add it for this session:"
      Write-Host "  `$env:PATH = '$escapedDir;' + `$env:PATH"
      Write-Host "Or persistently for your user account:"
      Write-Host "  `$userPath = [Environment]::GetEnvironmentVariable('PATH', 'User')"
      Write-Host "  [Environment]::SetEnvironmentVariable('PATH', (@('$escapedDir', `$userPath) | Where-Object { `$_ }) -join ';', 'User')"
    }
  } finally {
    if ($tmpDest -and (Test-Path -LiteralPath $tmpDest)) {
      Remove-Item -LiteralPath $tmpDest -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $tempDir) {
      Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
  }
}
