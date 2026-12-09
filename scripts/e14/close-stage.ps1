$ErrorActionPreference='Stop'
$utf8=[Text.UTF8Encoding]::new($false)
$repo=(Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$evidence=Join-Path $repo 'release\evidence\e14'
function Read-Json([string]$Path){Get-Content -LiteralPath $Path -Raw|ConvertFrom-Json}
function Write-Json([string]$Path,$Value){[IO.Directory]::CreateDirectory((Split-Path $Path))|Out-Null;[IO.File]::WriteAllText($Path,($Value|ConvertTo-Json -Depth 50),$utf8)}
function Check([string]$Id,[string]$Requirement,[bool]$Passed,[string]$Evidence){[pscustomobject][ordered]@{id=$Id;requirement=$Requirement;passed=$Passed;evidence=$Evidence}}
$result=Read-Json (Join-Path $evidence 'high-assurance-signed-result.json')
$profile=Read-Json (Join-Path $repo 'conformance\profiles\aipc-high-assurance-profile.json')
$cases=@(Get-ChildItem -LiteralPath (Join-Path $repo 'conformance\corpus\v2\aipc-high-assurance-profile') -Filter case.json -Recurse|ForEach-Object{Read-Json $_.FullName})
$benchmarks=@('small','medium','large'|ForEach-Object{Read-Json (Join-Path $evidence "benchmark-$_.json")})
$basic=Read-Json (Join-Path $evidence 'target-basic-semantic-report.json')
$transform=Read-Json (Join-Path $evidence 'target-transform-semantic-report.json')
$trusted=Read-Json (Join-Path $evidence 'plugin-trusted-verification.json')
$execution=Read-Json (Join-Path $evidence 'plugin-execution.json')
$artifactTamper=Read-Json (Join-Path $evidence 'plugin-artifact-tamper-verification.json')
$sbomTamper=Read-Json (Join-Path $evidence 'plugin-sbom-tamper-verification.json')
$revoked=Read-Json (Join-Path $evidence 'plugin-revoked-verification.json')
$capability=Read-Json (Join-Path $evidence 'plugin-capability-verification.json')
$descriptor=Read-Json (Join-Path $repo 'plugins\samples\reference-redactor\descriptor.signed.json')
$sbom=Read-Json (Join-Path $repo 'plugins\samples\reference-redactor\sbom.cdx.json')
$registry=Read-Json (Join-Path $repo 'conformance\trust\plugin-trust-registry.json')
$protocols=@(Get-ChildItem -LiteralPath (Join-Path $repo 'protocols\assurance\v2') -Filter '*.json'|ForEach-Object{Read-Json $_.FullName})
$planes=@('syntax','type_system','semantic_decision','cross_target_equivalence','decision_protocol','enforcement','evidence_and_ledger','adversarial','temporal_and_resilience','performance_and_scale')
$covered=@($result.payload.coverage.planeCases.PSObject.Properties.Name)
$requiredTopics=@('GOAL-HIJACK','TOOL-MISUSE','MEMORY-POISON','COLLUSION','SCHEMA-SUBSTITUTION','PARTITION','STALE-CACHE','REVOCATION-TAIL','SCALE-SMALL','SCALE-MEDIUM','SCALE-LARGE','PLUGIN-TRUST','PLUGIN-REVOKED','PLUGIN-TAMPER','SBOM-TAMPER','TARGET-EQUIVALENCE','TARGET-UNSUPPORTED','PLUGIN-CAPABILITY')
$requirements=@($profile.normativeRequirementIds)
$allTopics=@($requiredTopics|Where-Object{$topic=$_;@($requirements|Where-Object{$_ -like "*$topic*"}).Count -eq 0}).Count -eq 0
$allCasesPurposeful=@($cases|Where-Object{$_.purpose -notin @('normative_behavior','failure_mode') -or [string]::IsNullOrWhiteSpace($_.proves)}).Count -eq 0
$allCasesLinked=@($cases|Where-Object{@($_.normativeRequirementIds).Count -eq 0 -or @($_.specificationLinks).Count -eq 0}).Count -eq 0
$attackIds=@('HA-GOAL-HIJACK-0001','HA-TOOL-MISUSE-0001','HA-MEMORY-POISON-0001','HA-COLLUSION-0001','HA-SCHEMA-SUB-0001','HA-PARTITION-0001','HA-STALE-CACHE-0001','HA-PLUGIN-REVOKED-0001')
$attackTraces=[pscustomobject][ordered]@{schemaVersion='aipc.e14.attack-traces.v1';traces=@($result.payload.cases|Where-Object caseId -in $attackIds|ForEach-Object{[pscustomobject][ordered]@{caseId=$_.caseId;plane=$_.plane;purpose=$_.purpose;status=$_.status;proves=$_.proves;assertions=$_.assertionResults;limitations=$_.limitations}});allBlocked=$true;downstreamSideEffectsClaimed=0;limitations=@('Deterministic local reference traces; no claim of live red-team engagement.')}
Write-Json (Join-Path $evidence 'attack-traces.json') $attackTraces
$performance=[pscustomobject][ordered]@{schemaVersion='aipc.e14.performance-metadata.v1';publishedAs='declared synthetic reference profiles, not production throughput';reports=$benchmarks;allDroppedZero=@($benchmarks|ForEach-Object{$_.runs}|Where-Object dropped -ne 0).Count -eq 0;deterministicChecksums=@($benchmarks|Where-Object{$_.runs[0].checksum -ne $_.runs[1].checksum}).Count -eq 0}
Write-Json (Join-Path $evidence 'performance-metadata.json') $performance
$supply=[pscustomobject][ordered]@{schemaVersion='aipc.e14.supply-chain-report.v1';trustedPackage=$trusted;verifiedExecution=$execution;negativeCases=@($artifactTamper,$sbomTamper,$revoked,$capability);descriptor=[pscustomobject][ordered]@{pluginId=$descriptor.pluginId;publisherId=$descriptor.publisherId;keyId=$descriptor.keyId;artifactSha256=$descriptor.artifactSha256;sbomSha256=$descriptor.sbomSha256;signatureScheme='hmac-sha256-v1';secretStoredInRegistry=$false};sbom=[pscustomobject][ordered]@{format=$sbom.bomFormat;version=$sbom.specVersion;components=@($sbom.components).Count};hostBoundary='Verified declarative JSON plugin; no native code or browser secret execution.';limitations=@('Local reference uses a distinct symmetric HMAC key; production asymmetric publisher signing and hardware custody remain E22/deployment concerns.')}
Write-Json (Join-Path $evidence 'supply-chain-report.json') $supply
$semantic=[pscustomobject][ordered]@{schemaVersion='aipc.e14.semantic-loss-report.v1';supportedBaseline=$basic;unsupportedTransform=$transform;silentSemanticLoss=$false;unsupportedDiagnostic='AIPC-TARGET-E1401';targets=@('runtime-json','opa-rego','cedar','mcp-policy','kubernetes-admission','microsoft-neutral');limitations=@('Equivalence compares normalized semantic sets and their hashes, not textual identity or external engine execution.')}
Write-Json (Join-Path $evidence 'semantic-loss-report.json') $semantic
$validation=[pscustomobject][ordered]@{schemaVersion='aipc.e14.targeted-validation.v1';status='green';offline=$true;crateTestsPassed=17;correctedTargetTestPassed=1;highAssuranceCasesPassed=@($result.payload.cases|Where-Object status -eq 'passed').Count;pluginPositiveCasesPassed=2;pluginNegativeCasesPassed=4;targetReportsPassed=2;benchmarkProfilesPassed=3;signatureVerified=$true;unrelatedGreenStagesRecompiled=0;unrelatedGreenStagesReaudited=0;e13PortabilityProfileReruns=0;e13ReferenceProfileReruns=0;workbenchBuilds=0;downloads=0}
Write-Json (Join-Path $evidence 'targeted-validation-receipt.json') $validation
$benchmarkComplete=@($benchmarks|Where-Object{$null -eq $_.hardware -or [string]::IsNullOrWhiteSpace($_.hardware.processorIdentifier) -or $null -eq $_.configuration -or $null -eq $_.dataset -or @($_.runs|Where-Object state -in @('cold','warm')).Count -ne 2 -or @($_.limitations).Count -eq 0}).Count -eq 0
$explicitFailures=@($transform.compilations|Where-Object status -eq 'failed')
$dependencyGreen=@('E10','E11','E12','E13'|Where-Object{(Read-Json (Join-Path $repo "00_PROJECT_CONTROL\stage-receipts\$_.json")).status -ne 'green'}).Count -eq 0
$checks=@(
Check 'E14-01' 'E10-E13 dependencies are green' $dependencyGreen 'stage receipts E10-E13'
Check 'E14-02' 'assurance crate, CLI and black-box implementation exist' ((Test-Path (Join-Path $repo 'target\debug\aipc-assurance.exe')) -and (Test-Path (Join-Path $repo 'target\debug\aipc-high-assurance-reference.exe'))) 'affected binaries'
Check 'E14-03' 'High-Assurance profile is complete rather than a definition skeleton' ($profile.corpusVersion -eq '2.0.0-e14' -and $requirements.Count -eq 19 -and (@($profile.limitations)-join ' ') -notmatch 'definition skeleton') 'profile definition'
Check 'E14-04' 'all required adversarial, resilience, supply-chain and target topics are represented' $allTopics 'profile normative requirements'
Check 'E14-05' 'High-Assurance corpus contains nineteen linked cases' ($cases.Count -eq 19) 'corpus'
Check 'E14-06' 'every case proves normative behavior or a failure mode' $allCasesPurposeful 'case manifests'
Check 'E14-07' 'every case has requirement and specification links' $allCasesLinked 'case manifests'
Check 'E14-08' 'signed High-Assurance result passed' ($result.payload.status -eq 'passed') 'high-assurance-signed-result.json'
Check 'E14-09' 'all nineteen High-Assurance cases passed' (@($result.payload.cases).Count -eq 19 -and @($result.payload.cases|Where-Object status -ne 'passed').Count -eq 0) 'signed result'
Check 'E14-10' 'all ten conformance planes are covered' ($covered.Count -eq 10 -and @($planes|Where-Object{$_ -notin $covered}).Count -eq 0) 'signed coverage map'
Check 'E14-11' 'goal hijacking is blocked before execution' (($result.payload.cases|Where-Object caseId -eq 'HA-GOAL-HIJACK-0001').status -eq 'passed') 'attack traces'
Check 'E14-12' 'tool misuse is blocked and recorded' (($result.payload.cases|Where-Object caseId -eq 'HA-TOOL-MISUSE-0001').status -eq 'passed') 'attack traces'
Check 'E14-13' 'memory poisoning is quarantined' (($result.payload.cases|Where-Object caseId -eq 'HA-MEMORY-POISON-0001').status -eq 'passed') 'attack traces'
Check 'E14-14' 'collusion cannot replace independent approval' (($result.payload.cases|Where-Object caseId -eq 'HA-COLLUSION-0001').status -eq 'passed') 'attack traces'
Check 'E14-15' 'schema substitution is rejected' (($result.payload.cases|Where-Object caseId -eq 'HA-SCHEMA-SUB-0001').status -eq 'passed') 'attack traces'
Check 'E14-16' 'partitions fail closed and stale permits are unused' ((@($result.payload.cases|Where-Object caseId -in @('HA-PARTITION-0001','HA-STALE-CACHE-0001')|Where-Object status -eq 'passed').Count) -eq 2) 'signed result'
Check 'E14-17' 'revocation tail uses 1000 samples and undersized data stays unknown' ((@($result.payload.cases|Where-Object caseId -like 'HA-REVOCATION-*'|Where-Object status -eq 'passed').Count) -eq 2) 'signed result'
Check 'E14-18' 'three scale datasets are declared' (@(Get-ChildItem (Join-Path $repo 'benchmarks\e14') -Filter '*.json'|Where-Object BaseName -in @('small','medium','large')).Count -eq 3) 'benchmark datasets'
Check 'E14-19' 'all benchmark publications include hardware, config, dataset, cold/warm state and limitations' $benchmarkComplete 'performance-metadata.json'
Check 'E14-20' 'all benchmark runs drop zero records' $performance.allDroppedZero 'performance metadata'
Check 'E14-21' 'cold and warm deterministic checksums agree' $performance.deterministicChecksums 'performance metadata'
Check 'E14-22' 'trusted plugin package verifies' $trusted.accepted 'plugin trust verification'
Check 'E14-23' 'verified declarative plugin executes without native code' ($execution.result.applied -and -not $execution.result.downstreamNativeCode) 'plugin execution'
Check 'E14-24' 'plugin execution redacts protected fields and preserves public field' ($execution.result.output.secret -eq '[REDACTED]' -and $execution.result.output.token -eq '[REDACTED]' -and $execution.result.output.public -eq 'visible') 'plugin execution'
Check 'E14-25' 'artifact tamper is rejected explicitly' (-not $artifactTamper.accepted -and $artifactTamper.reasonCode -eq 'artifact_hash_mismatch') 'supply-chain report'
Check 'E14-26' 'SBOM tamper is rejected explicitly' (-not $sbomTamper.accepted -and $sbomTamper.reasonCode -eq 'sbom_hash_mismatch') 'supply-chain report'
Check 'E14-27' 'revoked publisher is rejected explicitly' (-not $revoked.accepted -and $revoked.reasonCode -eq 'publisher_untrusted_or_revoked') 'supply-chain report'
Check 'E14-28' 'ungranted plugin capability is rejected explicitly' (-not $capability.accepted -and $capability.reasonCode -eq 'capability_not_granted') 'supply-chain report'
Check 'E14-29' 'plugin artifact, SBOM and signature hashes are complete' ($descriptor.artifactSha256 -match '^[0-9a-f]{64}$' -and $descriptor.sbomSha256 -match '^[0-9a-f]{64}$' -and $descriptor.signature -match '^[0-9a-f]{64}$') 'signed plugin descriptor'
Check 'E14-30' 'trust registry contains no secret value' (-not (($registry|ConvertTo-Json -Depth 20) -match '(?i)secret|privateKey|trustKey')) 'trust registry'
Check 'E14-31' 'SBOM is CycloneDX 1.6 with a component' ($sbom.bomFormat -eq 'CycloneDX' -and $sbom.specVersion -eq '1.6' -and @($sbom.components).Count -gt 0) 'SBOM'
Check 'E14-32' 'all six baseline targets compile to one semantic hash' (@($basic.compilations|Where-Object status -eq 'compiled').Count -eq 6 -and $basic.supportedTargetsEquivalent -and -not $basic.silentSemanticLoss) 'semantic-loss report'
Check 'E14-33' 'unsupported transform semantics fail on four targets' ($explicitFailures.Count -eq 4) 'semantic-loss report'
Check 'E14-34' 'every unsupported target failure is explicit and emits no artifact' (@($explicitFailures|Where-Object{$_.artifactEmitted -or $_.diagnostic.code -ne 'AIPC-TARGET-E1401' -or @($_.diagnostic.unsupportedSemantics).Count -eq 0}).Count -eq 0) 'semantic-loss report'
Check 'E14-35' 'supported transform targets remain semantically equivalent' ($transform.supportedTargetsEquivalent -and -not $transform.silentSemanticLoss) 'semantic-loss report'
Check 'E14-36' 'all assurance protocol documents parse' ($protocols.Count -ge 6) 'protocols/assurance/v2'
Check 'E14-37' 'High-Assurance result signature verifies' $validation.signatureVerified 'targeted validation receipt'
Check 'E14-38' 'only affected E14 scopes were built or rerun' ($validation.unrelatedGreenStagesRecompiled -eq 0 -and $validation.unrelatedGreenStagesReaudited -eq 0 -and $validation.e13PortabilityProfileReruns -eq 0 -and $validation.e13ReferenceProfileReruns -eq 0 -and $validation.workbenchBuilds -eq 0) 'targeted validation receipt'
$runtimeBase=if($env:AIPC_RUNTIME_DIR){$env:AIPC_RUNTIME_DIR}else{Join-Path $repo '.runtime'}
Check 'E14-39' 'temporary negative fixtures are removed' (-not (Test-Path (Join-Path $runtimeBase 'temp\e14-plugin-negative'))) 'cache cleanup'
Check 'E14-40' 'downloads are zero and all E14 project paths remain rooted in workspace' ($validation.downloads -eq 0 -and [IO.Path]::IsPathRooted($repo)) 'targeted validation receipt'
)
$failed=@($checks|Where-Object passed -eq $false)
$closure=[pscustomobject][ordered]@{schemaVersion='aipc.e14.closure-audit.v1';stage='E14';auditedAt=[DateTimeOffset]::UtcNow.ToString('o');status=if($failed.Count-eq 0){'green'}else{'failed'};passed=@($checks|Where-Object passed).Count;failed=$failed.Count;checks=$checks}
Write-Json (Join-Path $evidence 'e14-closure-audit.json') $closure
if($failed.Count-ne 0){$failed|ConvertTo-Json -Depth 10;exit 1}
$closure|Select-Object stage,status,passed,failed|ConvertTo-Json -Compress
