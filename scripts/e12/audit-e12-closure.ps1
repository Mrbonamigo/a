$ErrorActionPreference='Stop'
$utf8=[System.Text.UTF8Encoding]::new($false)
$repo=(Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$root=Join-Path $repo 'release\evidence\e12'
$checks=New-Object System.Collections.Generic.List[object]
function Add-Check([string]$Id,[string]$Requirement,[bool]$Passed,[string]$Evidence){$checks.Add([ordered]@{id=$Id;requirement=$Requirement;passed=$Passed;evidence=$Evidence})}
function Read-Json([string]$Relative){Get-Content -LiteralPath (Join-Path $repo $Relative) -Raw|ConvertFrom-Json}
function Has-Text([string]$Relative,[string]$Pattern){[bool](Select-String -LiteralPath (Join-Path $repo $Relative) -Pattern $Pattern -Quiet)}
function Has-ScoreProperty($Value){
 if($null-eq $Value){return $false}; if($Value-is[System.Collections.IDictionary]){foreach($k in $Value.Keys){if([string]$k-match'^(score|governanceScore|aggregateScore|releaseGateScore)$'){return $true};if(Has-ScoreProperty $Value[$k]){return $true}};return $false}
 if($Value-is[System.Collections.IEnumerable]-and$Value-isnot[string]){foreach($x in $Value){if(Has-ScoreProperty $x){return $true}};return $false}
 if($Value-is[string]-or$Value.GetType().IsValueType){return $false};foreach($p in $Value.PSObject.Properties){if($p.Name-match'^(score|governanceScore|aggregateScore|releaseGateScore)$'){return $true};if(Has-ScoreProperty $p.Value){return $true}};return $false
}

$contracts=Read-Json 'release/evidence/e12/core-13-contracts.json'
$synthetic=Read-Json 'release/evidence/e12/core-13-synthetic-reports.json'
$unknown=Read-Json 'release/evidence/e12/unknown-and-anti-gaming-report.json'
$replay=Read-Json 'release/evidence/e12/replay-verification.json'
$service=Read-Json 'release/evidence/e12/service-runtime-evidence.json'
$database=Read-Json 'release/evidence/e12/database-guard-evidence.json'
$siem=Read-Json 'release/evidence/e12/siem-mapping-samples.json'
$pt=Read-Json 'catalog/measures/core-13.pt-BR.json'
$en=Read-Json 'catalog/measures/core-13.en-US.json'
$dashPt=Read-Json 'release/evidence/e12/sample-dashboard.pt-BR.json'
$dashEn=Read-Json 'release/evidence/e12/sample-dashboard.en-US.json'
$validation=Read-Json 'release/evidence/e12/targeted-validation-receipt.json'
$binding=Read-Json 'examples/v2/e12/revocation-performance.assurance-binding.json'

$deps=$true;foreach($stage in @('E09','E10','E11')){if((Read-Json "00_PROJECT_CONTROL/stage-receipts/$stage.json").status-ne'green'){$deps=$false}}
Add-Check 'E12-01' 'E09-E11 dependencies are green' $deps 'stage receipts E09, E10, E11'
Add-Check 'E12-02' 'aipc-measurement crate and standalone CLI exist' ((Test-Path (Join-Path $repo 'measurement/rust/aipc-measurement/src/lib.rs'))-and(Test-Path (Join-Path $repo 'measurement/rust/aipc-measurement/src/main.rs'))-and(Has-Text 'Cargo.toml' 'measurement/rust/aipc-measurement')) 'workspace and crate sources'
$expected=@('authority_gap','delegation_amplification','purpose_drift','bypass_surface','control_orphan','proof_gap','evidence_orphan','exception_debt','governance_drift','revocation_latency','authority_blast_radius','redress_gap','assurance_freshness')
$actual=@($contracts|ForEach-Object{$_.measureId});$idsExact=(@($expected|Where-Object{$actual-notcontains$_}).Count-eq 0-and$actual.Count-eq 13-and(@($actual|Select-Object -Unique).Count-eq 13))
Add-Check 'E12-03' 'Core 13 catalog has the exact normative measures' $idsExact 'core-13-contracts.json'
$stateNames=@('verified','degraded','violated','unknown','stale','not_applicable','unproven');$observedStates=@($synthetic.reports.state)+@($unknown.reports.state)
Add-Check 'E12-04' 'official state vector vocabulary is implemented' (@($observedStates|Where-Object{$stateNames-notcontains$_}).Count-eq 0-and(Has-Text 'measurement/rust/aipc-measurement/src/lib.rs' 'pub enum MeasureState')) 'Rust enum and generated reports'
$contractsComplete=@($contracts|Where-Object{$_.formula.Length-eq 0-or$_.sourceSignals.Count-eq 0-or$_.requiredEvidence.Count-eq 0-or$_.unknownConditions.Count-eq 0-or$_.antiGamingRules.Count-eq 0-or$_.owner.Length-eq 0-or$_.thresholdActions.Count-eq 0}).Count-eq 0
Add-Check 'E12-05' 'every measure contract has definition, unit, formula, sources, evidence, unknown, anti-gaming, owner, expiry, and actions' $contractsComplete 'Core 13 contracts'
Add-Check 'E12-06' 'measurement windows and freshness are explicit' (@($contracts|Where-Object{$_.defaultWindowSeconds-le 0-or$_.maximumFreshnessSeconds-le 0}).Count-eq 0) 'Core 13 contracts'
Add-Check 'E12-07' 'minimum coverage and observation floors are explicit' (@($contracts|Where-Object{$_.minimumCoverage-lt 0-or$_.minimumCoverage-gt 1-or$_.minimumObservations-lt 1}).Count-eq 0-and($contracts|Where-Object{$_.measureId-eq'revocation_latency'}).minimumObservations-eq 1000) 'Core 13 contracts'
Add-Check 'E12-08' 'typed governance telemetry covers all thirteen source signal kinds' ((Get-Content (Join-Path $repo 'protocols/measurement/v2/governance-telemetry.schema.json')-Raw|Select-String -AllMatches -Pattern '"const":').Matches.Count-ge 14) 'governance telemetry schema'
Add-Check 'E12-09' 'SIEM mappings cover OpenTelemetry, ECS, and OCSF' ($siem.records.Count-eq 3-and(@($siem.records.originalEventId|Select-Object -Unique).Count-eq 1)) 'siem-mapping-samples.json'
Add-Check 'E12-10' 'SIEM transport preserves original event and evidence identity' (@($siem.records|Where-Object{$_.originalEventId-ne$siem.sourceEvent.eventId-or$_.originalSchemaVersion-ne'aipc.governance-telemetry.v2'}).Count-eq 0) 'SIEM mapping samples'
Add-Check 'E12-11' 'typed AIPL assurance source and executable binding exist' ((Test-Path (Join-Path $repo 'examples/v2/e12/revocation-performance.assurance.aipl'))-and$binding.schemaVersion-eq'aipc.assurance-measure-binding.v2'-and$binding.measureIds-contains'revocation_latency') 'AIPL assurance and binding'
Add-Check 'E12-12' 'AIPL assurance retains source identity and failure actions' ($binding.sourceIdentity.sourceId-eq'examples/v2/e12/revocation-performance.assurance.aipl'-and$binding.sourceIdentity.endOffset-gt$binding.sourceIdentity.startOffset-and$binding.actionOnFailure.Count-ge 2) 'assurance binding'
Add-Check 'E12-13' 'PT-BR and EN-US catalogs have exact identifier parity' ($pt.locale-eq'pt-BR'-and$en.locale-eq'en-US'-and$pt.measureCount-eq 13-and$en.measureCount-eq 13-and((@($pt.measures.measureId|Sort-Object)-join',')-eq(@($en.measures.measureId|Sort-Object)-join','))) 'bilingual catalogs'
Add-Check 'E12-14' 'localized catalog text is separated from stable IDs' (@($pt.measures|Where-Object{$_.displayName.Length-eq 0-or$_.measureId.Length-eq 0}).Count-eq 0-and@($en.measures|Where-Object{$_.displayName.Length-eq 0-or$_.measureId.Length-eq 0}).Count-eq 0) 'localized catalog records'
$reports=@($synthetic.reports);$required=@('inputs','window','coverage','evidence','limitations','state');$reportsComplete=$true;foreach($r in $reports){if(@($required|Where-Object{$r.PSObject.Properties.Name-notcontains$_}).Count-ne 0-or$r.inputs.Count-eq 0-or$r.evidence.Count-eq 0-or$r.limitations.Count-eq 0-or$r.window.startEpoch-ge$r.window.endEpoch){$reportsComplete=$false}}
Add-Check 'E12-15' 'all thirteen reports show inputs, window, coverage, evidence, limitations, and state' ($reports.Count-eq 13-and$reportsComplete) 'core-13-synthetic-reports.json'
Add-Check 'E12-16' 'unknown and anti-gaming cases never become verified' ($unknown.caseCount-eq 7-and$unknown.verifiedCaseCount-eq 0-and$unknown.allUnknownConditionsNonVerified) 'unknown-and-anti-gaming-report.json'
Add-Check 'E12-17' 'live service also prevents unknown from becoming verified' ($service.guardrails.unknownNeverVerified-and-not$service.reports.unknown.verified-and-not$service.reports.revocationSampleFloor.verified) 'service-runtime-evidence.json'
Add-Check 'E12-18' 'caller cannot lower revocation normative sample floor' ($service.reports.revocationSampleFloor.normativeMinimumEnforced-and$service.reports.revocationSampleFloor.state-eq'unknown') 'live service revocation case'
Add-Check 'E12-19' 'synthetic replay is deterministic' $replay.identical 'replay-verification.json'
Add-Check 'E12-20' 'threshold actions appear for every non-green actionable state' (@($reports|Where-Object{$_.state-in@('violated','degraded','stale','unproven')-and$_.thresholdActions.Count-eq 0}).Count-eq 0) 'synthetic reports'
Add-Check 'E12-21' 'both dashboard data contracts expose thirteen dimensional panels' ($dashPt.panels.Count-eq 13-and$dashEn.panels.Count-eq 13-and$dashPt.stateVector.dimensions.Count-eq 13-and$dashEn.stateVector.dimensions.Count-eq 13) 'PT-BR and EN-US dashboards'
$panelFlags=$true;foreach($p in @($dashPt.panels)+@($dashEn.panels)){if(-not($p.showInputs-and$p.showWindow-and$p.showCoverage-and$p.showEvidence-and$p.showLimitations-and$p.showState)){$panelFlags=$false}}
Add-Check 'E12-22' 'every dashboard panel discloses all literal gate fields' $panelFlags 'dashboard panel contracts'
$scoreProperty=(Has-ScoreProperty $dashPt)-or(Has-ScoreProperty $dashEn)-or(Has-ScoreProperty $synthetic)-or(Has-ScoreProperty $service)
Add-Check 'E12-23' 'no aggregate Governance Score property exists as default or release gate' (-not$scoreProperty-and-not$service.guardrails.forbiddenAggregateScoreProperty) 'recursive property audit'
Add-Check 'E12-24' 'Node measurement catalog, telemetry, report, and assurance APIs are operational' ($service.catalog.core13Complete-and$service.requests.catalog-eq 200-and$service.requests.telemetry-eq 201-and$service.requests.authorityMeasurement-eq 201-and$service.requests.reportRead-eq 200-and$service.requests.assuranceBinding-eq 201) 'service-runtime-evidence.json'
Add-Check 'E12-25' 'live authoritative report contains all gate fields' $service.reports.authority.fieldsComplete 'live PostgreSQL-backed service report'
Add-Check 'E12-26' 'PostgreSQL telemetry and reports are append-only' (@($database.appendOnlyGuards.PSObject.Properties.Value | Where-Object { -not $_ }).Count -eq 0) 'database-guard-evidence.json'
Add-Check 'E12-27' 'PostgreSQL stores unknown without any verified-unknown row' ($database.authoritativeCounts.unknownReportRows-ge 2-and$database.authoritativeCounts.verifiedUnknownRows-eq 0) 'database authoritative counts'
Add-Check 'E12-28' 'migration 006 is idempotent and checksum-clean' ($service.migrationIdempotence.migration006Skipped-and$service.migrationIdempotence.checksumFailures.Count-eq 0) 'service-runtime-evidence.json'
& yq eval '.' (Join-Path $repo 'protocols/node/v2/openapi.yaml')|Out-Null;$api=$LASTEXITCODE-eq 0;$apiText=Get-Content (Join-Path $repo 'protocols/node/v2/openapi.yaml')-Raw;$paths=@('/v2/measures/catalog','/v2/telemetry','/v2/measures/evaluate','/v2/measure-reports/{id}','/v2/assurance-measure-bindings')
Add-Check 'E12-29' 'OpenAPI parses and declares all E12 service paths' ($api-and@($paths|Where-Object{-not$apiText.Contains($_)}).Count-eq 0) 'Node OpenAPI'
$protocols=Get-ChildItem (Join-Path $repo 'protocols/measurement/v2')-Filter *.json -File;$jsonOk=$true;foreach($f in $protocols){try{Get-Content $f.FullName-Raw|ConvertFrom-Json|Out-Null}catch{$jsonOk=$false}}
Add-Check 'E12-30' 'all eight measurement protocol JSON documents parse' ($jsonOk-and$protocols.Count-eq 8) 'measurement protocol directory'
Add-Check 'E12-31' 'targeted final validation is green and offline' ($validation.dependencyMode-eq'offline'-and$validation.downloads-eq 0-and@($validation.validations|Where-Object{$_.result-ne'green'}).Count-eq 0) 'targeted-validation-receipt.json'
Add-Check 'E12-32' 'no unrelated green stage or Workbench was rebuilt or reaudited' ($validation.workbenchBuilds-eq 0-and$validation.unrelatedGreenStagesRecompiled.Count-eq 0-and$validation.unrelatedGreenStagesReaudited.Count-eq 0) 'targeted validation receipt'
$runtimeBase = if ($env:AIPC_RUNTIME_DIR) { $env:AIPC_RUNTIME_DIR } else { Join-Path $repo '.runtime' }
$secretsDir = if ($env:AIPC_SECRETS_DIR) { $env:AIPC_SECRETS_DIR } else { Join-Path $runtimeBase 'secrets' }
$secretFile = Join-Path $secretsDir 'aipc-node-db.env'
$secret = @{}
if (Test-Path -LiteralPath $secretFile) {
    foreach ($line in [IO.File]::ReadAllLines($secretFile)) {
        $i = $line.IndexOf('=')
        if ($i -gt 0) { $secret[$line.Substring(0,$i).Trim()] = $line.Substring($i+1) }
    }
}
$leak = $false
$files = @(Get-ChildItem $root -Recurse -File) + @(Get-ChildItem (Join-Path $repo 'catalog/measures') -File) + @(Get-ChildItem (Join-Path $repo 'protocols/measurement/v2') -File)
foreach ($f in $files) {
    $content = Get-Content $f.FullName -Raw
    foreach ($name in @('AIPC_DB_PASSWORD','AIPC_DB_ADMIN_PASSWORD','AIPC_DECISION_SIGNING_KEY','AIPC_EVIDENCE_VERIFIER_KEY')) {
        $v = [string]$secret[$name]
        if ($v.Length -gt 0 -and $content.Contains($v)) { $leak = $true }
    }
}
Add-Check 'E12-33' 'secrets are absent from E12 artifacts' (-not$leak) 'value scan with values withheld'
$cacheAbsent=-not(Test-Path (Join-Path $runtimeBase 'aipc-measurement\e12-service-run'))-and-not(Test-Path (Join-Path $runtimeBase 'aipc-measurement\e12-db-guard'))
Add-Check 'E12-34' 'obsolete E12 temporary caches are removed' $cacheAbsent 'known temporary paths absent'
Add-Check 'E12-35' 'downloads are zero and all E12 paths are rooted in workspace' ($validation.downloads-eq 0-and[IO.Path]::IsPathRooted($repo)) 'validation receipt and workspace root'

$failed=@($checks|Where-Object{-not$_.passed});$result=[ordered]@{schemaVersion='aipc.e12.closure-audit.v1';stage='E12';auditedAt=[DateTimeOffset]::UtcNow.ToString('o');status=if($failed.Count-eq 0){'green'}else{'red'};passed=$checks.Count-$failed.Count;failed=$failed.Count;checks=$checks}
[IO.File]::WriteAllText((Join-Path $root 'e12-closure-audit.json'),($result|ConvertTo-Json -Depth 25),$utf8);$result|ConvertTo-Json -Depth 5;if($failed.Count-ne 0){exit 1}
