[CmdletBinding()]
param(
  [string]$RepositoryRoot=(Split-Path -Parent $PSScriptRoot),
  [string]$DotnetRoot=$env:AIPC_DOTNET_ROOT
)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$root=[IO.Path]::GetFullPath($RepositoryRoot).TrimEnd('\');if(-not(Test-Path -LiteralPath $root -PathType Container)){throw "Repository root missing: $root"}
$bundle=Join-Path $root 'release\reference-edition-r001';$evidence=Join-Path $root 'release\evidence\e24';if(Test-Path -LiteralPath $bundle){throw "Bundle already exists; E24 composition is single-pass: $bundle"};New-Item -ItemType Directory -Path $bundle,$evidence -Force|Out-Null

function Copy-Tree([string]$Source,[string]$Destination){if(-not(Test-Path -LiteralPath $Source -PathType Container)){throw "Source directory missing: $Source"};New-Item -ItemType Directory -Path $Destination -Force|Out-Null;foreach($entry in Get-ChildItem -LiteralPath $Source -Force){Copy-Item -LiteralPath $entry.FullName -Destination $Destination -Recurse -Force}}
function Copy-Leaf([string]$Source,[string]$Destination){if(-not(Test-Path -LiteralPath $Source -PathType Leaf)){throw "Source file missing: $Source"};$parent=Split-Path -Parent $Destination;if($parent){New-Item -ItemType Directory -Path $parent -Force|Out-Null};Copy-Item -LiteralPath $Source -Destination $Destination -Force}
function Get-Relative([string]$Base,[string]$Path){$baseUri=[Uri]::new(([IO.Path]::GetFullPath($Base).TrimEnd('\')+'\'));$pathUri=[Uri]::new([IO.Path]::GetFullPath($Path));[Uri]::UnescapeDataString($baseUri.MakeRelativeUri($pathUri).ToString()).Replace('/','\')}

# Authoritative E00 source/destination closure: resolve every baseline hash either in the current tree or in the immutable package-staging source mirror.
$matrixPath=Join-Path $root '00_PROJECT_CONTROL\SOURCE_DESTINATION_MATRIX.csv';$matrix=@(Import-Csv -LiteralPath $matrixPath);$closure=@();foreach($row in $matrix){$relative=$row.source_path.Replace('/','\');$current=[IO.Path]::GetFullPath((Join-Path $root $relative));$staged=[IO.Path]::GetFullPath((Join-Path $root ('release\package-staging\source\'+$relative)));$resolved=$null;$location=$null;foreach($candidate in @(@($current,'current-tree'),@($staged,'frozen-package-staging'))){if(Test-Path -LiteralPath $candidate[0] -PathType Leaf){$actual=(Get-FileHash -LiteralPath $candidate[0] -Algorithm SHA256).Hash.ToLowerInvariant();if($actual -eq $row.sha256.ToLowerInvariant()){$resolved=$candidate[0];$location=$candidate[1];break}}};if(-not $resolved){throw "Unresolved source/destination row: $($row.source_path)"};$closure += [pscustomobject]@{source_path=$row.source_path;sha256=$row.sha256.ToLowerInvariant();classification=$row.classification;destination=$row.destination;stage_owner=$row.stage_owner;baseline_status=$row.status;resolved_location=$location;resolved_path=(Get-Relative $root $resolved).Replace('\','/');closure_status='closed-by-checksum'}}
$closure|Export-Csv -LiteralPath (Join-Path $evidence 'source-destination-closure.csv') -NoTypeInformation -Encoding utf8
$locationCounts=[ordered]@{};foreach($group in $closure|Group-Object resolved_location){$locationCounts[$group.Name]=$group.Count};$classCounts=[ordered]@{};foreach($group in $closure|Group-Object classification){$classCounts[$group.Name]=$group.Count};[ordered]@{schemaVersion='aipc.e24.source-destination-closure.v1';status='green';total=$closure.Count;closed=$closure.Count;unresolved=0;locations=$locationCounts;classifications=$classCounts;matrixSha256=(Get-FileHash -LiteralPath $matrixPath -Algorithm SHA256).Hash.ToLowerInvariant()}|ConvertTo-Json -Depth 8|Set-Content -LiteralPath (Join-Path $evidence 'source-destination-closure.json') -Encoding utf8

$components=Join-Path $bundle 'components';New-Item -ItemType Directory -Path $components -Force|Out-Null

# Workbench: reuse the green E15-E19 binaries; include only Windows x64 native assets and omit symbols.
$workbenchSource=Join-Path $root 'workbench\dotnet\Aipc.Workbench.App\bin\Debug\net10.0';$workbenchTarget=Join-Path $components 'workbench';New-Item -ItemType Directory -Path $workbenchTarget -Force|Out-Null;foreach($file in Get-ChildItem -LiteralPath $workbenchSource -File){if($file.Extension -ne '.pdb'){Copy-Item -LiteralPath $file.FullName -Destination $workbenchTarget -Force}};Copy-Tree (Join-Path $workbenchSource 'runtimes\win-x64') (Join-Path $workbenchTarget 'runtimes\win-x64')

# Existing green products and public surfaces.
$nodeTarget=Join-Path $components 'node';Expand-Archive -LiteralPath (Join-Path $root 'release\aipc-node-local-service-v2-windows-x64.zip') -DestinationPath $nodeTarget
Copy-Tree (Join-Path $root 'release\observatory') (Join-Path $components 'observatory')
Copy-Tree (Join-Path $root 'release\canon') (Join-Path $components 'canon')
Copy-Tree (Join-Path $root 'release\partner-kit') (Join-Path $components 'partner-kit')
Copy-Tree (Join-Path $root 'protocols') (Join-Path $components 'protocols')
Copy-Tree (Join-Path $root 'conformance') (Join-Path $components 'conformance')
Copy-Tree (Join-Path $root 'release\governance') (Join-Path $components 'governance')
Copy-Leaf (Join-Path $root 'release\AIPC-Partner-Kit-Reference-R001.zip') (Join-Path $bundle 'artifacts\AIPC-Partner-Kit-Reference-R001.zip')
Copy-Leaf (Join-Path $root 'release\aipc-node-local-service-v2-windows-x64.zip') (Join-Path $bundle 'artifacts\aipc-node-local-service-v2-windows-x64.zip')

# Offline Windows x64 runtime for the existing framework-dependent Workbench binary.
$dotnetSource=$DotnetRoot;if([string]::IsNullOrWhiteSpace($dotnetSource) -and -not [string]::IsNullOrWhiteSpace($env:AIPC_DOTNET_BIN)){$dotnetSource=Split-Path -Parent $env:AIPC_DOTNET_BIN};if([string]::IsNullOrWhiteSpace($dotnetSource)){$dotnetSource=Split-Path -Parent (Get-Command dotnet -ErrorAction Stop).Source}
$dotnetSource=[IO.Path]::GetFullPath($dotnetSource).TrimEnd('\');$runtimeTarget=Join-Path $bundle 'runtime\dotnet';New-Item -ItemType Directory -Path $runtimeTarget -Force|Out-Null;foreach($name in @('dotnet.exe','LICENSE.txt','ThirdPartyNotices.txt')){if(Test-Path -LiteralPath (Join-Path $dotnetSource $name) -PathType Leaf){Copy-Leaf (Join-Path $dotnetSource $name) (Join-Path $runtimeTarget $name)}};$fxrDir=Get-ChildItem -LiteralPath (Join-Path $dotnetSource 'host\fxr') -Directory|Where-Object{$_.Name -like '10.0.*'}|Sort-Object Name -Descending|Select-Object -First 1;if(-not $fxrDir){$fxrDir=Get-ChildItem -LiteralPath (Join-Path $dotnetSource 'host\fxr') -Directory|Sort-Object Name -Descending|Select-Object -First 1};if(-not $fxrDir){throw "No host/fxr runtime found in $dotnetSource"};Copy-Tree $fxrDir.FullName (Join-Path $runtimeTarget ('host\fxr\'+$fxrDir.Name));$appRuntimeDir=Get-ChildItem -LiteralPath (Join-Path $dotnetSource 'shared\Microsoft.NETCore.App') -Directory|Where-Object{$_.Name -like '10.0.*'}|Sort-Object Name -Descending|Select-Object -First 1;if(-not $appRuntimeDir){$appRuntimeDir=Get-ChildItem -LiteralPath (Join-Path $dotnetSource 'shared\Microsoft.NETCore.App') -Directory|Sort-Object Name -Descending|Select-Object -First 1};if(-not $appRuntimeDir){throw "No Microsoft.NETCore.App runtime found in $dotnetSource"};Copy-Tree $appRuntimeDir.FullName (Join-Path $runtimeTarget ('shared\Microsoft.NETCore.App\'+$appRuntimeDir.Name))

# Manuals, release guidance, screenshots, and governance control plane.
Copy-Tree (Join-Path $root 'docs\manuals') (Join-Path $bundle 'docs\manuals')
Copy-Tree (Join-Path $root 'docs\release-r001') (Join-Path $bundle 'docs\release-r001')
if(Test-Path -LiteralPath (Join-Path $root 'release\screenshots')){Copy-Tree (Join-Path $root 'release\screenshots') (Join-Path $bundle 'screenshots\product')}
Copy-Tree (Join-Path $root 'release\evidence\e20') (Join-Path $bundle 'screenshots\observatory-e20')

$room=Join-Path $bundle 'evidence-room';New-Item -ItemType Directory -Path $room -Force|Out-Null;foreach($stage in 0..23){$name='e{0:d2}' -f $stage;$source=Join-Path $root ('release\evidence\'+$name);if(Test-Path -LiteralPath $source){Copy-Tree $source (Join-Path $room ('stages\'+$name))}}
Copy-Tree (Join-Path $root '00_PROJECT_CONTROL\stage-receipts') (Join-Path $room 'project-control\stage-receipts')
Copy-Tree (Join-Path $root '00_PROJECT_CONTROL\stage-contracts') (Join-Path $room 'project-control\stage-contracts')
Copy-Tree (Join-Path $root '00_PROJECT_CONTROL\touched-scopes') (Join-Path $room 'project-control\touched-scopes')
foreach($name in @('PROJECT_CONSTITUTION.md','AUTHORITY_ORDER.md','DECISION_LOG.md','GREEN_EVIDENCE_REGISTRY.json','LIMITATIONS.md','ROADMAP_EXECUTION.md','SOURCE_DESTINATION_MATRIX.csv')){Copy-Leaf (Join-Path $root ('00_PROJECT_CONTROL\'+$name)) (Join-Path $room ('project-control\'+$name))}
Copy-Leaf (Join-Path $evidence 'source-destination-closure.csv') (Join-Path $room 'e24\source-destination-closure.csv')
Copy-Leaf (Join-Path $evidence 'source-destination-closure.json') (Join-Path $room 'e24\source-destination-closure.json')

# Installer, launchers, and offline server.
$installTarget=Join-Path $bundle 'install';New-Item -ItemType Directory -Path $installTarget -Force|Out-Null;foreach($name in @('Install-AIPC-ReferenceEdition.ps1','Rollback-AIPC-ReferenceEdition.ps1','Backup-AIPC-Data.ps1','Restore-AIPC-Data.ps1','Serve-AIPC-Static.ps1')){Copy-Leaf (Join-Path $root ('release\installer\'+$name)) (Join-Path $installTarget $name)};foreach($name in @('Launch-Workbench.cmd','Launch-Node.cmd','Serve-Observatory.cmd','Serve-Canon.cmd')){Copy-Leaf (Join-Path $root ('release\installer\'+$name)) (Join-Path $bundle $name)}

$layout=[ordered]@{schemaVersion='aipc.reference-edition.layout.v1';releaseId='AIPC-v2-Reference-Edition-R001';platform='windows-x64';components=@('workbench','node','observatory','canon','partner-kit','protocols','conformance','governance');runtime="dotnet-$($appRuntimeDir.Name)-windows-x64";evidenceStages='E00-E24';sourceDestinationRows=$closure.Count;composition='existing-green-artifacts-by-checksum';recompiledGreenScopes=0}
New-Item -ItemType Directory -Path (Join-Path $bundle 'manifests') -Force|Out-Null;$layout|ConvertTo-Json -Depth 8|Set-Content -LiteralPath (Join-Path $bundle 'manifests\PACKAGE-LAYOUT.json') -Encoding utf8
Copy-Leaf (Join-Path $root 'docs\release-r001\INSTALLATION_AIR_GAP_AND_HANDOFF.md') (Join-Path $bundle 'README.md')

[ordered]@{status='composed';bundle=$bundle;sourceDestinationClosed=$closure.Count;files=@(Get-ChildItem -LiteralPath $bundle -Recurse -File).Count;bytes=(Get-ChildItem -LiteralPath $bundle -Recurse -File|Measure-Object Length -Sum).Sum}|ConvertTo-Json -Depth 5
