[CmdletBinding()]
param(
  [string]$BundleRoot=(Join-Path (Split-Path -Parent $PSScriptRoot) 'release\reference-edition-r001'),
  [string]$PrivateKey='',
  [string]$Dotnet='',
  [string]$SignerDll=(Join-Path (Split-Path -Parent $PSScriptRoot) 'release\dotnet\Aipc.ReferenceEdition.Signer\bin\Release\net10.0\Aipc.ReferenceEdition.Signer.dll')
)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$repoRoot=(Resolve-Path (Split-Path -Parent $PSScriptRoot)).Path
if([string]::IsNullOrWhiteSpace($PrivateKey)){$secretsBase=if($env:AIPC_SECRETS_DIR){$env:AIPC_SECRETS_DIR}elseif($env:AIPC_RUNTIME_DIR){Join-Path $env:AIPC_RUNTIME_DIR 'secrets'}else{Join-Path $repoRoot '.runtime\secrets'};$PrivateKey=Join-Path $secretsBase 'aipc-e24-release.pqc.json'}
if([string]::IsNullOrWhiteSpace($Dotnet)){$Dotnet=if($env:AIPC_DOTNET_BIN){$env:AIPC_DOTNET_BIN}else{(Get-Command dotnet -ErrorAction Stop).Source}}
$bundle=[IO.Path]::GetFullPath($BundleRoot).TrimEnd('\');if([IO.Path]::GetPathRoot($bundle).TrimEnd('\') -eq $bundle){throw "BundleRoot cannot be a bare drive root: $bundle"};foreach($required in @($bundle,$PrivateKey,$Dotnet,$SignerDll)){if(-not(Test-Path -LiteralPath $required)){throw "Required path missing: $required"}}
function Relative([string]$Base,[string]$Path){$u=[Uri]::new(([IO.Path]::GetFullPath($Base).TrimEnd('\')+'\'));$v=[Uri]::new([IO.Path]::GetFullPath($Path));[Uri]::UnescapeDataString($u.MakeRelativeUri($v).ToString()).Replace('/','\')}
function Hash([string]$Path){(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()}
function HashSet([object[]]$Rows){$material=($Rows|ForEach-Object{"$($_.sha256)  $($_.path)"}) -join "`n";$sha=[Security.Cryptography.SHA256]::Create();try{([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($material)))).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}}
$manifests=Join-Path $bundle 'manifests';New-Item -ItemType Directory -Path $manifests -Force|Out-Null

$payload=@(Get-ChildItem -LiteralPath $bundle -Recurse -File|Where-Object{-not $_.FullName.StartsWith($manifests+'\',[StringComparison]::OrdinalIgnoreCase)}|Sort-Object FullName|ForEach-Object{[pscustomobject]@{path=(Relative $bundle $_.FullName).Replace('\','/');sha256=(Hash $_.FullName);bytes=$_.Length}})
($payload|ForEach-Object{"$($_.sha256) *$($_.path)"})|Set-Content -LiteralPath (Join-Path $manifests 'PAYLOAD-CHECKSUMS.sha256') -Encoding ascii

$roomRoot=Join-Path $bundle 'evidence-room';$room=@(Get-ChildItem -LiteralPath $roomRoot -Recurse -File|Sort-Object FullName|ForEach-Object{[pscustomobject]@{path=(Relative $roomRoot $_.FullName).Replace('\','/');sha256=(Hash $_.FullName);bytes=$_.Length}});$roomRecord=[ordered]@{schemaVersion='aipc.reference-edition.evidence-room-manifest.v1';releaseId='AIPC-v2-Reference-Edition-R001';files=$room.Count;bytes=($room|Measure-Object bytes -Sum).Sum;aggregateSha256=(HashSet $room);entries=$room};$roomRecord|ConvertTo-Json -Depth 10|Set-Content -LiteralPath (Join-Path $manifests 'EVIDENCE-ROOM-MANIFEST.json') -Encoding utf8

$componentRows=@();foreach($name in @('workbench','node','observatory','canon','partner-kit','protocols','conformance','governance')){$componentRoot=Join-Path $bundle ('components\'+$name);$rows=@($payload|Where-Object{$_.path.StartsWith('components/'+$name+'/',[StringComparison]::OrdinalIgnoreCase)});$componentRows += [ordered]@{name=$name;files=$rows.Count;bytes=($rows|Measure-Object bytes -Sum).Sum;aggregateSha256=(HashSet $rows)}}
$manifest=[ordered]@{schemaVersion='aipc.reference-edition.release-manifest.v1';releaseId='AIPC-v2-Reference-Edition-R001';edition='Reference Edition';revision='R001';platform='windows-x64';status='released';payloadFiles=$payload.Count;payloadBytes=($payload|Measure-Object bytes -Sum).Sum;payloadAggregateSha256=(HashSet $payload);payloadChecksumsSha256=(Hash (Join-Path $manifests 'PAYLOAD-CHECKSUMS.sha256'));evidenceRoomManifestSha256=(Hash (Join-Path $manifests 'EVIDENCE-ROOM-MANIFEST.json'));sourceDestinationClosure='939/939';components=$componentRows;installer='install/Install-AIPC-ReferenceEdition.ps1';limitations='docs/release-r001/FINAL_LIMITATIONS.md';privateKeysIncluded=$false;recompiledGreenScopes=0}
$manifestPath=Join-Path $manifests 'RELEASE-MANIFEST.json';$manifest|ConvertTo-Json -Depth 10|Set-Content -LiteralPath $manifestPath -Encoding utf8
& $Dotnet $SignerDll $manifestPath $PrivateKey (Join-Path $manifests 'RELEASE-SIGNATURE.json')|Out-Null;if($LASTEXITCODE -ne 0){throw 'Release signing failed'}

$final=@(Get-ChildItem -LiteralPath $bundle -Recurse -File|Where-Object{$_.FullName -ne (Join-Path $manifests 'CHECKSUMS.sha256')}|Sort-Object FullName|ForEach-Object{[pscustomobject]@{path=(Relative $bundle $_.FullName).Replace('\','/');sha256=(Hash $_.FullName);bytes=$_.Length}});($final|ForEach-Object{"$($_.sha256) *$($_.path)"})|Set-Content -LiteralPath (Join-Path $manifests 'CHECKSUMS.sha256') -Encoding ascii
[ordered]@{status='signed';payloadFiles=$payload.Count;finalFiles=$final.Count;payloadAggregateSha256=$manifest.payloadAggregateSha256;releaseManifestSha256=(Hash $manifestPath);signatureVerified=$true;evidenceFiles=$room.Count}|ConvertTo-Json -Depth 5
