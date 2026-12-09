[CmdletBinding()]
param([Parameter(Mandatory)][string]$Destination,[Parameter(Mandatory)][string]$RollbackPath)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
function Get-SafeFullPath([string]$Value) { if ([string]::IsNullOrWhiteSpace($Value)) { throw 'Path cannot be empty.' }; $full=[System.IO.Path]::GetFullPath($Value).TrimEnd('\'); if([System.IO.Path]::GetPathRoot($full).TrimEnd('\') -eq $full){throw "Bare drive root is not allowed: $full"}; $full }
$destinationPath=Get-SafeFullPath $Destination
$rollback=Get-SafeFullPath $RollbackPath
if(-not (Test-Path -LiteralPath $destinationPath -PathType Container)){throw "Current installation missing: $destinationPath"}
if(-not (Test-Path -LiteralPath $rollback -PathType Container)){throw "Rollback source missing: $rollback"}
$stamp=[DateTimeOffset]::UtcNow.ToString('yyyyMMddTHHmmssfffZ')
$superseded=$destinationPath+'.superseded.'+$stamp
$forwardData=$destinationPath+'.forward-data.'+$stamp
if(Test-Path -LiteralPath (Join-Path $destinationPath 'data')){Copy-Item -LiteralPath (Join-Path $destinationPath 'data') -Destination $forwardData -Recurse -Force}
try { Move-Item -LiteralPath $destinationPath -Destination $superseded; Move-Item -LiteralPath $rollback -Destination $destinationPath } catch { if((-not (Test-Path -LiteralPath $destinationPath)) -and (Test-Path -LiteralPath $superseded)){Move-Item -LiteralPath $superseded -Destination $destinationPath}; throw }
$forwardDataValue=if(Test-Path -LiteralPath $forwardData){$forwardData}else{$null}
$receipt=[ordered]@{schemaVersion='aipc.reference-edition.rollback-receipt.v1';status='rolled-back';rolledBackAt=[DateTimeOffset]::UtcNow.ToString('o');destination=$destinationPath;restoredFrom=$rollback;supersededPath=$superseded;forwardDataRecoveryPath=$forwardDataValue}
$receipt|ConvertTo-Json -Depth 5|Set-Content -LiteralPath (Join-Path $destinationPath 'rollback-receipt.json') -Encoding utf8
$receipt|ConvertTo-Json -Depth 5
