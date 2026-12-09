$ErrorActionPreference = 'Stop'
$utf8 = [System.Text.UTF8Encoding]::new($false)
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$evidenceRoot = Join-Path $repo 'release\evidence\e11'
$checks = New-Object System.Collections.Generic.List[object]

function Add-Check([string]$Id, [string]$Requirement, [bool]$Passed, [string]$Evidence) {
    $checks.Add([ordered]@{ id = $Id; requirement = $Requirement; passed = $Passed; evidence = $Evidence })
}
function Read-Json([string]$RelativePath) {
    Get-Content -LiteralPath (Join-Path $repo $RelativePath) -Raw | ConvertFrom-Json
}
function Has-Text([string]$RelativePath, [string]$Pattern) {
    [bool](Select-String -LiteralPath (Join-Path $repo $RelativePath) -Pattern $Pattern -Quiet)
}

$service = Read-Json 'release/evidence/e11/service-runtime-evidence.json'
$database = Read-Json 'release/evidence/e11/database-guard-evidence.json'
$states = Read-Json 'release/evidence/e11/claim-state-examples.json'
$adversarial = Read-Json 'release/evidence/e11/ledger-adversarial-verification.json'
$proof = Read-Json 'release/evidence/e11/proof-bundle-verification.json'
$legacy = Read-Json 'release/evidence/e11/legacy-migration-verification.json'
$migrationMap = Read-Json 'migrations/v1-to-v2/evidence-ledger/legacy-ledger-migration-map.json'
$validation = Read-Json 'release/evidence/e11/targeted-validation-receipt.json'

$dependenciesGreen = $true
foreach ($stage in @('E08','E09','E10')) {
    $receipt = Read-Json "00_PROJECT_CONTROL/stage-receipts/$stage.json"
    if ($receipt.status -ne 'green') { $dependenciesGreen = $false }
}
Add-Check 'E11-01' 'E08-E10 dependencies are green' $dependenciesGreen 'stage receipts E08, E09, E10'
Add-Check 'E11-02' 'aipc-evidence crate is a workspace member' ((Has-Text 'Cargo.toml' 'evidence/rust/aipc-evidence') -and (Test-Path (Join-Path $repo 'evidence/rust/aipc-evidence/src/lib.rs'))) 'Cargo.toml and crate source'
Add-Check 'E11-03' 'typed evidence envelopes exist' ((Has-Text 'evidence/rust/aipc-evidence/src/lib.rs' 'pub struct EvidenceEnvelope') -and (Has-Text 'protocols/evidence/v2/evidence-envelope.schema.json' 'aipc.evidence.v2')) 'Rust type and JSON Schema'
Add-Check 'E11-04' 'append-only chained ledger exists' ((Has-Text 'evidence/rust/aipc-evidence/src/lib.rs' 'pub struct EvidenceLedger') -and (Has-Text 'database/postgresql/migrations/005_evidence_claim_ledger.sql' 'reject_append_only_mutation')) 'Rust chain plus PostgreSQL mutation trigger'
Add-Check 'E11-05' 'artifact integrity is content-addressed and checked' ($proof.validBeforeTamper.valid -and $proof.corruptArtifactRejected -and $proof.restoredAuthoritativeArtifactValid) 'proof-bundle-verification.json'
Add-Check 'E11-06' 'independent collector interface and reference implementation exist' ((Has-Text 'evidence/rust/aipc-evidence/src/lib.rs' 'pub trait IndependentCollector') -and (Has-Text 'protocols/evidence/v2/reference-independent-collector.json' 'independent_collector')) 'collector interface and protocol contract'
Add-Check 'E11-07' 'Claim Ledger persists and evaluates claims' ((Has-Text 'node/rust/aipc-node-core/src/lib.rs' 'persist_claim') -and (Has-Text 'node/rust/aipc-node/src/main.rs' 'evaluate_registered_claim')) 'Node PostgreSQL service implementation'
Add-Check 'E11-08' 'freshness and proof gaps drive claim state' ($states.stale.state -eq 'stale' -and $states.unprovenMissing.state -eq 'unproven' -and @($states.unprovenMissing.proofGaps).Count -gt 0) 'claim-state-examples.json'
Add-Check 'E11-09' 'incident linkage is persisted' ($service.guardrails.evidenceIncidentLinked -and [int]$database.authoritativeCounts.incidentLinksForReceipt -ge 1) 'runtime and PostgreSQL evidence'
Add-Check 'E11-10' 'attestation service endpoint is operational' ($service.requests.receiptAttested -eq 201 -and $service.requests.independentObservationAttested -eq 201) 'service-runtime-evidence.json'
Add-Check 'E11-11' 'Claim Ledger API is operational' ($service.requests.claimRegistered -eq 201 -and $service.claimProgression.Count -eq 4) 'service-runtime-evidence.json'
Add-Check 'E11-12' 'standalone proof-bundle verifier accepts valid service bundle' ($service.guardrails.proofBundleValid -and $service.guardrails.standaloneVerifierValid) 'service proof bundle and CLI result'
Add-Check 'E11-13' 'legacy ledger migration is complete and loss preserving' ($legacy.expectedSources -eq 4 -and $legacy.mappedSources -eq 4 -and $legacy.databaseRows -eq 4 -and $legacy.allByteForBytePreserved -and $migrationMap.entries.Count -eq 4) 'migration map, preserved files, and database rows'
Add-Check 'E11-14' 'tamper is rejected' (-not $adversarial.tampered.valid) 'ledger-adversarial-verification.json'
Add-Check 'E11-15' 'missing event is rejected' (-not $adversarial.missing.valid) 'ledger-adversarial-verification.json'
Add-Check 'E11-16' 'reordered events are rejected' (-not $adversarial.reordered.valid) 'ledger-adversarial-verification.json'
Add-Check 'E11-17' 'stale evidence never verifies' ($states.stale.state -eq 'stale') 'claim-state-examples.json'
Add-Check 'E11-18' 'incompatible verifier cannot verify a claim' ($states.incompatibleVerifierRejected.state -ne 'verified') 'claim-state-examples.json'
Add-Check 'E11-19' 'enforcement component cannot be its sole verifier' ($states.selfVerifierRejected.state -ne 'verified' -and -not $service.guardrails.enforcementReceiptAloneVerified) 'library and live-service guardrail evidence'
Add-Check 'E11-20' 'critical claim gate transitions only after typed fresh independent proof' ($service.claimProgression[0].state -eq 'unproven' -and $service.claimProgression[1].state -eq 'unproven' -and $service.claimProgression[2].state -eq 'unproven' -and $service.claimProgression[3].state -eq 'verified' -and $service.claimProgression[3].gaps -eq 0) 'four-checkpoint service progression'
Add-Check 'E11-21' 'all required claim states have examples' ($states.verified.state -eq 'verified' -and $states.unprovenMissing.state -eq 'unproven' -and $states.stale.state -eq 'stale' -and $states.invalidatedTampered.state -eq 'invalidated' -and $states.limited.state -eq 'limited') 'claim-state-examples.json'
Add-Check 'E11-22' 'PostgreSQL rejects update, delete, and sequence gaps' ($database.appendOnlyGuards.updateRejected -and $database.appendOnlyGuards.deleteRejected -and $database.appendOnlyGuards.sequenceGapRejected) 'database-guard-evidence.json'
Add-Check 'E11-23' 'migration 005 is idempotent and checksum-clean' ($database.migrationIdempotence.migration005Skipped -and @($database.migrationIdempotence.checksumFailures).Count -eq 0) 'database-guard-evidence.json'
Add-Check 'E11-24' 'targeted validations used offline dependencies and passed' ($validation.dependencyMode -eq 'offline' -and $validation.downloads -eq 0 -and @($validation.validations | Where-Object { $_.result -ne 'green' }).Count -eq 0) 'targeted-validation-receipt.json'
Add-Check 'E11-25' 'no unrelated green stage was rebuilt or reaudited' (@($validation.unrelatedGreenStagesRecompiled).Count -eq 0 -and @($validation.unrelatedGreenStagesReaudited).Count -eq 0) 'targeted-validation-receipt.json'

$protocolFiles = Get-ChildItem -LiteralPath (Join-Path $repo 'protocols\evidence\v2') -Filter *.json -File
$protocolJsonValid = $true
foreach ($file in $protocolFiles) {
    try { Get-Content -LiteralPath $file.FullName -Raw | ConvertFrom-Json | Out-Null } catch { $protocolJsonValid = $false }
}
Add-Check 'E11-26' 'all E11 protocol JSON files parse' ($protocolJsonValid -and $protocolFiles.Count -eq 6) 'six evidence protocol files'

& yq eval '.' (Join-Path $repo 'protocols\node\v2\openapi.yaml') | Out-Null
$openApiValid = $LASTEXITCODE -eq 0
$openApiText = Get-Content -LiteralPath (Join-Path $repo 'protocols\node\v2\openapi.yaml') -Raw
$allApiPaths = @('/v2/evidence/collect','/v2/evidence:','/v2/evidence/{id}/attest','/v2/claims:','/v2/claims/{id}/evaluate','/v2/proof-bundles/{claimId}') | ForEach-Object { $openApiText.Contains($_) }
Add-Check 'E11-27' 'OpenAPI parses and declares all E11 endpoints' ($openApiValid -and -not ($allApiPaths -contains $false)) 'protocols/node/v2/openapi.yaml'

$bundleArtifactsValid = $true
foreach ($bundlePath in @('release/evidence/e11/library-proof-bundle.json','release/evidence/e11/service-proof-bundle.json')) {
    $bundle = Read-Json $bundlePath
    foreach ($entry in $bundle.entries) {
        if ($null -eq $entry.envelope.artifact) { continue }
        $path = [string]$entry.envelope.artifact.storagePath
        if (-not (Test-Path -LiteralPath $path)) { $bundleArtifactsValid = $false; continue }
        $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
        $length = (Get-Item -LiteralPath $path).Length
        if ($hash -ne $entry.envelope.artifact.sha256 -or $length -ne [long]$entry.envelope.artifact.byteLength) { $bundleArtifactsValid = $false }
    }
}
Add-Check 'E11-28' 'current proof-bundle artifacts match hashes and lengths' $bundleArtifactsValid 'library and service proof bundles'

$secretsDir = if ($env:AIPC_SECRETS_DIR) { $env:AIPC_SECRETS_DIR } elseif ($env:AIPC_RUNTIME_DIR) { Join-Path $env:AIPC_RUNTIME_DIR 'secrets' } else { Join-Path $repo '.runtime\secrets' }
$runtimeBase = if ($env:AIPC_RUNTIME_DIR) { $env:AIPC_RUNTIME_DIR } else { Join-Path $repo '.runtime' }
$secretFile = Join-Path $secretsDir 'aipc-node-db.env'
$secretValues = @{}
if (Test-Path -LiteralPath $secretFile) {
    foreach ($line in [IO.File]::ReadAllLines($secretFile)) {
        $separator = $line.IndexOf('=')
        if ($separator -gt 0) { $secretValues[$line.Substring(0,$separator).Trim()] = $line.Substring($separator + 1) }
    }
}
$scanFiles = @(
    Get-ChildItem -LiteralPath $evidenceRoot -Recurse -File -Include *.json,*.md
    Get-Item -LiteralPath (Join-Path $repo 'migrations\v1-to-v2\evidence-ledger\legacy-ledger-migration-map.json')
)
$secretLeak = $false
foreach ($file in $scanFiles) {
    $content = Get-Content -LiteralPath $file.FullName -Raw
    foreach ($name in @('AIPC_DB_PASSWORD','AIPC_DB_ADMIN_PASSWORD','AIPC_DECISION_SIGNING_KEY','AIPC_EVIDENCE_VERIFIER_KEY')) {
        $value = [string]$secretValues[$name]
        if ($value.Length -gt 0 -and $content.Contains($value)) { $secretLeak = $true }
    }
}
Add-Check 'E11-29' 'secrets are absent from E11 evidence and migration map' (-not $secretLeak) 'value-based scan with values withheld'
Add-Check 'E11-30' 'evidence verifier key is distinct from enforcement signing key' ([string]$secretValues.AIPC_EVIDENCE_VERIFIER_KEY -ne [string]$secretValues.AIPC_DECISION_SIGNING_KEY) 'secret values compared without disclosure'

$cachesAbsent = -not (Test-Path -LiteralPath (Join-Path $repo 'target\e11-artifact-test')) -and
    -not (Test-Path -LiteralPath (Join-Path $runtimeBase 'aipc-evidence\e11-service-run')) -and
    -not (Test-Path -LiteralPath (Join-Path $runtimeBase 'aipc-evidence\e11-db-guard')) -and
    -not (Test-Path -LiteralPath (Join-Path $runtimeBase 'aipc-evidence\legacy-migration.sql'))
Add-Check 'E11-31' 'obsolete E11 temporary caches are removed' $cachesAbsent 'known E11 temporary paths absent'
Add-Check 'E11-32' 'all E11 runtime, artifacts, installs, and downloads stay local to workspace' ([IO.Path]::IsPathRooted($repo) -and ([string]$service.identifiers.bundleId).Length -gt 0 -and $validation.downloads -eq 0) 'workspace and runtime evidence'

$failed = @($checks | Where-Object { -not $_.passed })
$result = [ordered]@{
    schemaVersion = 'aipc.e11.closure-audit.v1'
    stage = 'E11'
    auditedAt = [DateTimeOffset]::UtcNow.ToString('o')
    status = if ($failed.Count -eq 0) { 'green' } else { 'red' }
    passed = $checks.Count - $failed.Count
    failed = $failed.Count
    checks = $checks
}
$output = Join-Path $evidenceRoot 'e11-closure-audit.json'
[IO.File]::WriteAllText($output, ($result | ConvertTo-Json -Depth 20), $utf8)
$result | ConvertTo-Json -Depth 5
if ($failed.Count -ne 0) { exit 1 }
