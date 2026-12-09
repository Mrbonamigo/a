[CmdletBinding()]
param(
  [Parameter(Mandatory)][string]$Installation,
  [string]$BackupRoot = $(if ($env:AIPC_BACKUP_DIR) { $env:AIPC_BACKUP_DIR } elseif ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA 'AIPC Reference Edition Backups' } else { Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'AIPC Reference Edition Backups' })
)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
function Get-SafeFullPath([string]$v){if([string]::IsNullOrWhiteSpace($v)){throw 'Path cannot be empty.'};$f=[IO.Path]::GetFullPath($v).TrimEnd('\');if([IO.Path]::GetPathRoot($f).TrimEnd('\') -eq $f){throw "Bare drive root is not allowed: $f"};$f}
function Get-RelativePathLegacy([string]$b,[string]$p){$u=[Uri]::new(([IO.Path]::GetFullPath($b).TrimEnd('\')+'\'));$v=[Uri]::new([IO.Path]::GetFullPath($p));[Uri]::UnescapeDataString($u.MakeRelativeUri($v).ToString()).Replace('/','\')}
$installationPath=Get-SafeFullPath $Installation;$backupBase=Get-SafeFullPath $BackupRoot;$data=Join-Path $installationPath 'data';if(-not(Test-Path -LiteralPath $data -PathType Container)){throw "Data directory missing: $data"}
$target=Join-Path $backupBase ([DateTimeOffset]::UtcNow.ToString('yyyyMMddTHHmmssfffZ'));New-Item -ItemType Directory -Path $target -Force|Out-Null;Copy-Item -LiteralPath $data -Destination (Join-Path $target 'data') -Recurse -Force
$files=@(Get-ChildItem -LiteralPath (Join-Path $target 'data') -Recurse -File|Sort-Object FullName|ForEach-Object{$filePath=$_.FullName;$relative=Get-RelativePathLegacy -b $target -p $filePath;[pscustomobject]@{path=$relative.Replace('\','/');sha256=(Get-FileHash -LiteralPath $filePath -Algorithm SHA256).Hash.ToLowerInvariant();bytes=$_.Length}})
$receipt=[ordered]@{schemaVersion='aipc.reference-edition.backup-receipt.v1';status='complete';createdAt=[DateTimeOffset]::UtcNow.ToString('o');installation=$installationPath;backup=$target;files=$files};$receipt|ConvertTo-Json -Depth 8|Set-Content -LiteralPath (Join-Path $target 'backup-receipt.json') -Encoding utf8;$receipt|ConvertTo-Json -Depth 8
