[CmdletBinding()]
param(
  [string]$PackageRoot = (Split-Path -Parent $PSScriptRoot),
  [string]$Destination = $(if ($env:AIPC_INSTALL_DIR) { $env:AIPC_INSTALL_DIR } elseif ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA 'AIPC Reference Edition R001' } else { Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'AIPC Reference Edition R001' }),
  [switch]$SkipChecksumVerification
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Get-SafeFullPath([string]$PathValue) {
  if ([string]::IsNullOrWhiteSpace($PathValue)) { throw 'Path cannot be empty.' }
  $full = [System.IO.Path]::GetFullPath($PathValue).TrimEnd('\')
  if ([System.IO.Path]::GetPathRoot($full).TrimEnd('\') -eq $full) { throw "Bare drive root is not allowed: $full" }
  return $full
}

$package = Get-SafeFullPath $PackageRoot
$destinationPath = Get-SafeFullPath $Destination
if (-not (Test-Path -LiteralPath $package -PathType Container)) { throw "Package root not found: $package" }
if ($destinationPath.StartsWith($package + '\', [System.StringComparison]::OrdinalIgnoreCase) -or $package.StartsWith($destinationPath + '\', [System.StringComparison]::OrdinalIgnoreCase)) { throw 'Package root and destination must be independent directories.' }

if (-not $SkipChecksumVerification) {
  $checksumFile = Join-Path $package 'manifests\CHECKSUMS.sha256'
  if (-not (Test-Path -LiteralPath $checksumFile -PathType Leaf)) { throw 'Final checksum manifest is missing.' }
  foreach ($line in [System.IO.File]::ReadAllLines($checksumFile)) {
    if ([string]::IsNullOrWhiteSpace($line)) { continue }
    if ($line.Length -lt 67) { throw "Malformed checksum line: $line" }
    $expected = $line.Substring(0, 64).ToLowerInvariant()
    $relative = $line.Substring(66).TrimStart('*').Replace('/', '\')
    $candidate = [System.IO.Path]::GetFullPath((Join-Path $package $relative))
    if (-not $candidate.StartsWith($package + '\', [System.StringComparison]::OrdinalIgnoreCase)) { throw "Unsafe checksum path: $relative" }
    if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) { throw "Checksum target missing: $relative" }
    $actual = (Get-FileHash -LiteralPath $candidate -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) { throw "Checksum mismatch: $relative" }
  }
}

$parent = Split-Path -Parent $destinationPath
New-Item -ItemType Directory -Path $parent -Force | Out-Null
$stamp = [DateTimeOffset]::UtcNow.ToString('yyyyMMddTHHmmssfffZ')
$staging = Join-Path $parent ('.aipc-r001-staging-' + $stamp)
if (Test-Path -LiteralPath $staging) { throw "Staging path already exists: $staging" }
New-Item -ItemType Directory -Path $staging | Out-Null

foreach ($entry in Get-ChildItem -LiteralPath $package -Force) {
  Copy-Item -LiteralPath $entry.FullName -Destination $staging -Recurse -Force
}

$rollback = $null
try {
  if (Test-Path -LiteralPath $destinationPath) {
    $oldData = Join-Path $destinationPath 'data'
    if (Test-Path -LiteralPath $oldData -PathType Container) {
      Copy-Item -LiteralPath $oldData -Destination (Join-Path $staging 'data') -Recurse -Force
    }
    $rollback = $destinationPath + '.rollback.' + $stamp
    Move-Item -LiteralPath $destinationPath -Destination $rollback
  }
  Move-Item -LiteralPath $staging -Destination $destinationPath
} catch {
  if ((-not (Test-Path -LiteralPath $destinationPath)) -and $rollback -and (Test-Path -LiteralPath $rollback)) {
    Move-Item -LiteralPath $rollback -Destination $destinationPath
  }
  if (Test-Path -LiteralPath $staging) { Remove-Item -LiteralPath $staging -Recurse -Force }
  throw
}

$receipt = [ordered]@{
  schemaVersion = 'aipc.reference-edition.install-receipt.v1'
  status = 'installed'
  installedAt = [DateTimeOffset]::UtcNow.ToString('o')
  destination = $destinationPath
  packageRoot = $package
  releaseId = 'AIPC-v2-Reference-Edition-R001'
  rollbackPath = $rollback
  dataPreserved = (Test-Path -LiteralPath (Join-Path $destinationPath 'data'))
  checksumsVerified = (-not $SkipChecksumVerification)
}
$receipt | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $destinationPath 'install-receipt.json') -Encoding utf8
$receipt | ConvertTo-Json -Depth 5
