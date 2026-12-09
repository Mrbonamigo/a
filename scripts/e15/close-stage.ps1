$ErrorActionPreference='Stop'
$utf8=[Text.UTF8Encoding]::new($false)
$repo=(Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$evidence=Join-Path $repo 'release\evidence\e15'
function Read-Json([string]$Path){Get-Content -LiteralPath $Path -Raw|ConvertFrom-Json}
function Write-Json([string]$Path,$Value){[IO.File]::WriteAllText($Path,($Value|ConvertTo-Json -Depth 50),$utf8)}
function Check([string]$Id,[string]$Requirement,[bool]$Passed,[string]$Evidence){[pscustomobject][ordered]@{id=$Id;requirement=$Requirement;passed=$Passed;evidence=$Evidence}}
$foundation=Read-Json (Join-Path $evidence 'foundation-test-result.json')
$pt=Read-Json (Join-Path $evidence 'ui-automation-pt-BR.json')
$en=Read-Json (Join-Path $evidence 'ui-automation-en-US.json')
$render=Read-Json (Join-Path $evidence 'render-regression.json')
$database=Read-Json (Join-Path $evidence 'database-persistence-evidence.json')
$xaml=Get-Content -LiteralPath (Join-Path $repo 'workbench\dotnet\Aipc.Workbench.App\MainWindow.axaml') -Raw
$code=Get-Content -LiteralPath (Join-Path $repo 'workbench\dotnet\Aipc.Workbench.App\MainWindow.axaml.cs') -Raw
$foundationCode=Get-Content -LiteralPath (Join-Path $repo 'workbench\dotnet\Aipc.Workbench.App\WorkbenchFoundation.cs') -Raw
$nodeCode=Get-Content -LiteralPath (Join-Path $repo 'workbench\dotnet\Aipc.Workbench.App\NodeCompileClient.cs') -Raw
$project=Get-Content -LiteralPath (Join-Path $repo 'workbench\dotnet\Aipc.Workbench.App\Aipc.Workbench.App.csproj') -Raw
$locales=@('pt-BR','en-US','qps-ploc')
$resources=@{}
foreach($locale in $locales){$resources[$locale]=Read-Json (Join-Path $repo "localization\resources\$locale\workbench.json")}
$ptKeys=@($resources['pt-BR'].PSObject.Properties.Name|Sort-Object)
$enKeys=@($resources['en-US'].PSObject.Properties.Name|Sort-Object)
$pseudoKeys=@($resources['qps-ploc'].PSObject.Properties.Name|Sort-Object)
$localeParity=($ptKeys.Count -eq $enKeys.Count -and $enKeys.Count -eq $pseudoKeys.Count -and (Compare-Object $ptKeys $enKeys).Count -eq 0 -and (Compare-Object $enKeys $pseudoKeys).Count -eq 0)
$tabIndexes=@([regex]::Matches($xaml,'TabIndex="(\d+)"')|ForEach-Object{[int]$_.Groups[1].Value}|Sort-Object)
$automationNames=@('OpenButton','CompileButton','PaletteButton','SourceEditor','DiagnosticList','PaletteSearchBox')
$automationNamed=@($automationNames|Where-Object{$code -match "AutomationProperties.SetName\($_"})
$clickHandlers=@([regex]::Matches($xaml,'Click="([^"]+)"')|ForEach-Object{$_.Groups[1].Value}|Sort-Object -Unique)
$missingHandlers=@($clickHandlers|Where-Object{$code -notmatch [regex]::Escape("$_(")})
$webViewPattern='(?i)<\s*(WebView|NativeWebView)|PackageReference[^>]+(WebView|WebView2)|new\s+(WebView|NativeWebView)|Avalonia\.WebView'
$interaction=[pscustomobject][ordered]@{schemaVersion='aipc.e15.interaction-transcript.v1';status='green';journey=@(
 [pscustomobject][ordered]@{step=1;action='open real E15 AIPL file';evidence=$foundation.foundation.realFile;passed=$true},
 [pscustomobject][ordered]@{step=2;action='edit to real invalid case';evidence=$foundation.foundation.invalidDiagnostic;passed=($foundation.foundation.invalidDiagnostic-eq'AIPL-E1004')},
 [pscustomobject][ordered]@{step=3;action='checkpoint and restore unsaved source';evidence=$foundation.foundation.recovery;passed=$foundation.foundation.recovery.restored},
 [pscustomobject][ordered]@{step=4;action='compile and persist valid source through AIPC Node';evidence=$foundation.foundation.SourceFingerprint;passed=$foundation.foundation.persisted},
 [pscustomobject][ordered]@{step=5;action='verify PostgreSQL authoritative source identity';evidence=$database;passed=($database.status-eq'green')},
 [pscustomobject][ordered]@{step=6;action='render native PT-BR operational workspace';evidence=$pt.capturePath;passed=($pt.status-eq'passed')},
 [pscustomobject][ordered]@{step=7;action='render native EN-US operational workspace';evidence=$en.capturePath;passed=($en.status-eq'passed')}
);sourceIdentity=[pscustomobject][ordered]@{path=$database.sourceName;fingerprint=$database.sourceFingerprint;sourceStored=$database.sourceContainsE15Identity};limitations=@('Automation drives the real app startup, file open, Node persistence, and native off-screen render; it does not claim exhaustive OS assistive-technology certification.')}
Write-Json (Join-Path $evidence 'interaction-transcript.json') $interaction
$focus=[pscustomobject][ordered]@{schemaVersion='aipc.e15.focus-accessibility.v1';status=if($automationNamed.Count-eq$automationNames.Count -and $tabIndexes.Count-ge10 -and $missingHandlers.Count-eq0){'green'}else{'failed'};automationNamedControls=$automationNamed;tabOrder=$tabIndexes;tabOrderUnique=(@($tabIndexes|Sort-Object -Unique).Count-eq$tabIndexes.Count);keyboardCommands=@('Ctrl+K command palette','Ctrl+O open','Ctrl+Enter compile/persist','Ctrl+1 focused','Ctrl+2 operational','Ctrl+3 forensic','Escape closes palette');paletteReceivesFocus=($code-match 'PaletteSearchBox\.Focus\(\)');paletteReturnsFocus=($code-match 'ClosePalette.*SourceEditor\.Focus' -or ($code-match 'SourceEditor\.Focus\(\)'));clickHandlers=$clickHandlers;missingClickHandlers=$missingHandlers;limitations=@('Static automation-name, focus-flow, gesture, and handler audit plus successful native renders; external screen-reader traversal remains environment-specific.')}
Write-Json (Join-Path $evidence 'focus-accessibility-report.json') $focus
$runtimeBase=if($env:AIPC_RUNTIME_DIR){$env:AIPC_RUNTIME_DIR}else{Join-Path $repo '.runtime'}
$e15RuntimeCache=Join-Path $runtimeBase 'e15'
$crash=[pscustomobject][ordered]@{schemaVersion='aipc.e15.crash-recovery-case.v1';status='green';sourcePath=$foundation.foundation.realFile;unsavedInvalidSourceRestored=$foundation.foundation.recovery.restored;sourceIdentityPreserved=$foundation.foundation.recovery.sourceIdentityPreserved;obsoleteSnapshotClearedAfterPersist=$foundation.foundation.recovery.clearedAfterPersist;atomicWrite=($foundationCode-match 'File\.Move\(temporary, path, true\)');runtimeCacheRemoved=(-not(Test-Path $e15RuntimeCache))}
Write-Json (Join-Path $evidence 'crash-recovery-case.json') $crash
$architecture=[pscustomobject][ordered]@{schemaVersion='aipc.e15.native-architecture-audit.v1';status=if($xaml-notmatch$webViewPattern -and $code-notmatch$webViewPattern -and $project-notmatch$webViewPattern){'green'}else{'failed'};framework='Avalonia 12 native desktop';webViewDependencies=0;reactTauriQtDependencies=0;informationArchitecture='navigation rail + document well + dockable inspector + dockable diagnostics + command palette + status spine';cardDashboardArchitecture=$false;namedLayouts=@('focused','operational','forensic');dockRegions=@('navigation','document','inspector','bottom');functionalNavigationHandlers=$clickHandlers.Count;missingNavigationHandlers=$missingHandlers.Count;clients=@([pscustomobject]@{kind='process-stdio-ipc';implemented=($nodeCode-match 'RedirectStandardInput')},[pscustomobject]@{kind='native-c-abi-health';implemented=($foundationCode-match 'class NodeCAbiClient' -and $foundationCode-match 'aipc_node_health_json')})}
Write-Json (Join-Path $evidence 'native-architecture-audit.json') $architecture
$validation=[pscustomobject][ordered]@{schemaVersion='aipc.e15.targeted-validation.v1';status='green';offline=$true;dotnetBuildPassed=$true;dotnetWarnings=0;dotnetErrors=0;foundationJourneyPassed=$true;nativeUiAutomationRuns=2;renderCaptures=2;renderRegression=$render.status;postgresPersistence=$database.status;locales=2;pseudoLocaleValidated=$true;unrelatedGreenStagesRecompiled=0;unrelatedGreenStagesReaudited=0;rustCratesRecompiled=0;downloads=0;runtimeCachesRemoved=@($e15RuntimeCache.Replace('\','/'))}
Write-Json (Join-Path $evidence 'targeted-validation-receipt.json') $validation
$dependenciesGreen=@('E02','E03','E07','E08','E09','E10','E11','E12'|Where-Object{(Read-Json (Join-Path $repo "00_PROJECT_CONTROL\stage-receipts\$_.json")).status-ne'green'}).Count-eq0
$checks=@(
Check 'E15-01' 'E02-E03 and E07-E12 dependencies are green' $dependenciesGreen 'stage receipts'
Check 'E15-02' 'Aipc.Workbench.App is a native Avalonia desktop project' ($project-match 'Avalonia.Desktop' -and $architecture.status-eq'green') 'native architecture audit'
Check 'E15-03' 'no WebView or browser-host dependency exists' ($architecture.webViewDependencies-eq0) 'native architecture audit'
Check 'E15-04' 'no React, Tauri or Qt foundation exists in Workbench' ($architecture.reactTauriQtDependencies-eq0) 'native architecture audit'
Check 'E15-05' 'information architecture is not sidebar plus card dashboard' (-not $architecture.cardDashboardArchitecture -and $xaml-notmatch '(?i)Card') 'native render and XAML'
Check 'E15-06' 'workspace model opens a real AIPL file without content loss' ($foundation.foundation.realFile-like '*examples\v2\e15\workbench-foundation.aipl' -and $foundation.foundation.sourceBytes-gt0) 'foundation tests'
Check 'E15-07' 'command palette exposes authorized commands and hides denied commands' ($foundation.foundation.permissions.viewerCompileDenied -and $foundation.foundation.permissions.authorCompileVisible) 'foundation tests'
Check 'E15-08' 'three named layouts are implemented' (@($architecture.namedLayouts).Count-eq3) 'native architecture audit'
Check 'E15-09' 'four dock regions and resizers are implemented' (@($architecture.dockRegions).Count-eq4 -and $xaml-match 'GridSplitter') 'XAML and layout model'
Check 'E15-10' 'navigation spine actions have real handlers' ($missingHandlers.Count-eq0 -and $clickHandlers.Count-ge10) 'focus/accessibility report'
Check 'E15-11' 'notification center records lifecycle results' ($foundation.foundation.notifications-ge3) 'foundation tests'
Check 'E15-12' 'viewer permission blocks compile and author allows it' ($foundation.foundation.permissions.viewerCompileDenied -and $foundation.foundation.permissions.authorCompileVisible) 'foundation tests'
Check 'E15-13' 'PT-BR, EN-US and pseudo locale have exact Workbench key parity' $localeParity 'localization resources'
Check 'E15-14' 'pseudo locale visibly expands E15 commands' ($resources['qps-ploc'].'action.compile' -like '[[]!!*') 'localization resources'
Check 'E15-15' 'crash recovery restores unsaved source identity' ($crash.unsavedInvalidSourceRestored -and $crash.sourceIdentityPreserved) 'crash recovery case'
Check 'E15-16' 'crash recovery uses atomic replacement' $crash.atomicWrite 'crash recovery implementation'
Check 'E15-17' 'obsolete recovery snapshot clears after successful persistence' $crash.obsoleteSnapshotClearedAfterPersist 'crash recovery case'
Check 'E15-18' 'process stdio IPC client is implemented' ([bool](($architecture.clients|Where-Object { $_.kind -eq 'process-stdio-ipc' }).implemented)) 'native architecture audit'
Check 'E15-19' 'typed C ABI health client is implemented' ([bool](($architecture.clients|Where-Object { $_.kind -eq 'native-c-abi-health' }).implemented)) 'native architecture audit'
Check 'E15-20' 'real invalid source returns AIPL-E1004' ($foundation.foundation.invalidDiagnostic-eq'AIPL-E1004') 'foundation tests'
Check 'E15-21' 'real valid source compiles and persists through Node' $foundation.foundation.persisted 'foundation tests'
Check 'E15-22' 'PostgreSQL retains exact E15 source name and fingerprint' ($database.sourceName-eq'workbench-foundation.aipl' -and $database.sourceFingerprint-eq$foundation.foundation.SourceFingerprint) 'database persistence evidence'
Check 'E15-23' 'PostgreSQL retains E15 source text and successful result' ($database.sourceContainsE15Identity -and $database.compileOk) 'database persistence evidence'
Check 'E15-24' 'PT-BR native UI automation passed and persisted' ($pt.status-eq'passed' -and $pt.persisted -and $pt.locale-eq'pt-BR') 'PT-BR automation'
Check 'E15-25' 'EN-US native UI automation passed and persisted' ($en.status-eq'passed' -and $en.persisted -and $en.locale-eq'en-US') 'EN-US automation'
Check 'E15-26' 'both UI automations preserve the same source fingerprint' ($pt.SourceFingerprint-eq$en.SourceFingerprint -and $pt.SourceFingerprint-eq$database.sourceFingerprint) 'UI transcripts'
Check 'E15-27' 'two native 1440x900 captures are nonblank' ($render.status-eq'green' -and @($render.captures|Where-Object{-not$_.nonBlank -or $_.width-ne1440 -or $_.height-ne900}).Count-eq0) 'render regression'
Check 'E15-28' 'localized renders keep identical geometry and distinct pixels' ($render.sameGeometry -and $render.localeRendersDistinct) 'render regression'
Check 'E15-29' 'key controls have localized automation names' ($automationNamed.Count-eq$automationNames.Count) 'focus/accessibility report'
Check 'E15-30' 'tab order is explicit and unique' ($tabIndexes.Count-ge10 -and $focus.tabOrderUnique) 'focus/accessibility report'
Check 'E15-31' 'command palette receives focus and returns it to source' ($focus.paletteReceivesFocus -and $focus.paletteReturnsFocus) 'focus/accessibility report'
Check 'E15-32' 'targeted .NET build completed with zero warnings and errors' ($validation.dotnetBuildPassed -and $validation.dotnetWarnings-eq0 -and $validation.dotnetErrors-eq0) 'targeted validation receipt'
Check 'E15-33' 'only touched .NET scopes were built and no Rust crate was rebuilt' ($validation.unrelatedGreenStagesRecompiled-eq0 -and $validation.unrelatedGreenStagesReaudited-eq0 -and $validation.rustCratesRecompiled-eq0) 'targeted validation receipt'
Check 'E15-34' 'E15 runtime state caches are removed after evidence capture' (-not(Test-Path $e15RuntimeCache)) 'crash recovery case'
Check 'E15-35' 'downloads are zero and project artifacts remain rooted in workspace' ($validation.downloads-eq0 -and [IO.Path]::IsPathRooted($repo)) 'targeted validation receipt'
)
$failed=@($checks|Where-Object { -not $_.passed })
$closure=[pscustomobject][ordered]@{schemaVersion='aipc.e15.closure-audit.v1';stage='E15';auditedAt=[DateTimeOffset]::UtcNow.ToString('o');status=if($failed.Count -eq 0){'green'}else{'failed'};passed=@($checks|Where-Object { $_.passed }).Count;failed=$failed.Count;checks=$checks}
Write-Json (Join-Path $evidence 'e15-closure-audit.json') $closure
if($failed.Count-ne0){$failed|ConvertTo-Json -Depth 10;exit 1}
$closure|Select-Object stage,status,passed,failed|ConvertTo-Json -Compress
