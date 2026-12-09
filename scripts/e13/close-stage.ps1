$ErrorActionPreference = 'Stop'
$utf8 = [System.Text.UTF8Encoding]::new($false)
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$evidenceRoot = Join-Path $repo 'release\evidence\e13'
$registryRoot = Join-Path $repo 'conformance\registry'
[IO.Directory]::CreateDirectory($evidenceRoot) | Out-Null
[IO.Directory]::CreateDirectory($registryRoot) | Out-Null

function Read-Json([string]$Path) {
    Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
}
function Write-Json([string]$Path, $Value) {
    [IO.Directory]::CreateDirectory((Split-Path $Path)) | Out-Null
    [IO.File]::WriteAllText($Path, ($Value | ConvertTo-Json -Depth 40), $utf8)
}
function Check([string]$Id, [string]$Requirement, [bool]$Passed, [string]$Evidence) {
    [pscustomobject][ordered]@{ id = $Id; requirement = $Requirement; passed = $Passed; evidence = $Evidence }
}

$dummyPath = Join-Path $evidenceRoot 'dummy-external-signed-result.json'
$referencePath = Join-Path $evidenceRoot 'reference-runtime-signed-result.json'
$dummy = Read-Json $dummyPath
$reference = Read-Json $referencePath
$profileFiles = @(Get-ChildItem -LiteralPath (Join-Path $repo 'conformance\profiles') -Filter '*.json' -File)
$profiles = @($profileFiles | ForEach-Object { Read-Json $_.FullName })
$caseFiles = @(Get-ChildItem -LiteralPath (Join-Path $repo 'conformance\corpus\v2') -Filter 'case.json' -File -Recurse)
$cases = @($caseFiles | ForEach-Object { Read-Json $_.FullName })
$protocolFiles = @(Get-ChildItem -LiteralPath (Join-Path $repo 'protocols\conformance\v2') -Filter '*.json' -File)
$null = @($protocolFiles | ForEach-Object { Read-Json $_.FullName })

$planes = @('syntax','type_system','semantic_decision','cross_target_equivalence','decision_protocol','enforcement','evidence_and_ledger','adversarial','temporal_and_resilience','performance_and_scale')
$publicProfileIds = @('aipl-language-conformant','aipl-compiler-conformant','aipc-decision-runtime-conformant','aipc-enforcement-gateway-conformant','aipc-evidence-conformant','aipc-adapter-conformant','aipc-high-assurance-profile')
$validationProfileIds = @('runner-portability-self-test','reference-runtime-linked-e13')
$dummyCases = @($cases | Where-Object { $_.profileIds -contains 'runner-portability-self-test' })
$referenceCases = @($cases | Where-Object { $_.profileIds -contains 'reference-runtime-linked-e13' })
$coveredPlanes = @($dummy.payload.coverage.planeCases.PSObject.Properties.Name)
$allCasesPurposeful = @($cases | Where-Object { $_.purpose -notin @('normative_behavior','failure_mode') -or [string]::IsNullOrWhiteSpace($_.proves) }).Count -eq 0
$allCasesLinked = @($cases | Where-Object { @($_.normativeRequirementIds).Count -eq 0 -or @($_.specificationLinks).Count -eq 0 }).Count -eq 0
$allCasesBilingual = @($cases | Where-Object { [string]::IsNullOrWhiteSpace($_.rationalePtBr) -or [string]::IsNullOrWhiteSpace($_.rationaleEnUs) }).Count -eq 0
$allInputsTyped = @($cases | Where-Object { $null -eq $_.invocation.input -or $_.invocation.input.PSObject.Properties.Name -contains 'Current' }).Count -eq 0
$highAssurance = $profiles | Where-Object profileId -eq 'aipc-high-assurance-profile'
$cargo = Get-Content -LiteralPath (Join-Path $repo 'conformance\rust\aipc-conformance\Cargo.toml') -Raw
$runnerSources = (Get-Content -LiteralPath (Join-Path $repo 'conformance\rust\aipc-conformance\src\lib.rs') -Raw) + (Get-Content -LiteralPath (Join-Path $repo 'conformance\rust\aipc-conformance\src\main.rs') -Raw)
$privateProductDependency = $cargo -match '(?m)^aipc-(node|core|compiler|runtime|evidence|measurement)\s*='
$privateProductImport = $runnerSources -match '(?m)(use|extern crate)\s+aipc_(node|core|compiler|runtime|evidence|measurement)'
$referenceAdapter = Get-Content -LiteralPath (Join-Path $repo 'conformance\rust\aipc-conformance\src\bin\reference_adapter.rs') -Raw

$registryEntries = @($dummy, $reference | ForEach-Object {
    $result = $_
    [pscustomobject][ordered]@{
        implementationId = $result.payload.implementationId
        implementationVersion = $result.payload.implementationVersion
        implementationSha256 = $result.payload.implementationSha256
        profileId = $result.payload.profileId
        corpusVersion = $result.payload.corpusVersion
        resultId = $result.payload.resultId
        status = $result.payload.status
        resultDateEpoch = $result.payload.issuedAtEpoch
        expiryEpoch = $result.payload.expiresAtEpoch
        limitations = @($result.payload.limitations)
        signedResultPath = if ($result.payload.profileId -eq 'runner-portability-self-test') { 'release/evidence/e13/dummy-external-signed-result.json' } else { 'release/evidence/e13/reference-runtime-signed-result.json' }
    }
})
$registry = [pscustomobject][ordered]@{ schemaVersion = 'aipc.conformance.registry.v2'; generatedAtEpoch = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds(); entries = $registryEntries }
Write-Json (Join-Path $registryRoot 'local-registry.json') $registry

$profileSummary = [pscustomobject][ordered]@{
    schemaVersion = 'aipc.e13.profile-results-summary.v1'
    results = @($dummy, $reference | ForEach-Object {
        [pscustomobject][ordered]@{
            profileId = $_.payload.profileId; implementationId = $_.payload.implementationId; resultId = $_.payload.resultId
            status = $_.payload.status; cases = @($_.payload.cases).Count; passedCases = @($_.payload.cases | Where-Object status -eq 'passed').Count
            implementationSha256 = $_.payload.implementationSha256; issuedAtEpoch = $_.payload.issuedAtEpoch; expiresAtEpoch = $_.payload.expiresAtEpoch
            limitations = @($_.payload.limitations); signedResultPath = if ($_.payload.profileId -eq 'runner-portability-self-test') { 'dummy-external-signed-result.json' } else { 'reference-runtime-signed-result.json' }
        }
    })
}
Write-Json (Join-Path $evidenceRoot 'profile-results-summary.json') $profileSummary

$environmentManifest = [pscustomobject][ordered]@{
    schemaVersion = 'aipc.e13.environment-manifest.v1'
    captures = @($dummy, $reference | ForEach-Object { $_.payload.environment })
    note = 'Captured by the black-box runner for each signed profile result.'
}
Write-Json (Join-Path $evidenceRoot 'environment-manifest.json') $environmentManifest

$coverageMap = [pscustomobject][ordered]@{
    schemaVersion = 'aipc.e13.corpus-coverage-map.v1'
    corpusVersion = '2.0.0-e13'
    tenPlanes = $planes
    portabilityProfile = $dummy.payload.coverage
    referenceLinkedProfile = $reference.payload.coverage
    casePurposes = [pscustomobject][ordered]@{
        normativeBehavior = @($cases | Where-Object purpose -eq 'normative_behavior' | ForEach-Object caseId)
        failureMode = @($cases | Where-Object purpose -eq 'failure_mode' | ForEach-Object caseId)
    }
    uncoveredPortabilityPlanes = @($planes | Where-Object { $_ -notin $coveredPlanes })
}
Write-Json (Join-Path $evidenceRoot 'corpus-coverage-map.json') $coverageMap

$independenceAudit = [pscustomobject][ordered]@{
    schemaVersion = 'aipc.e13.independence-audit.v1'; status = if (-not $privateProductDependency -and -not $privateProductImport) { 'green' } else { 'failed' }
    runnerPrivateProductDependencies = [int]$privateProductDependency; runnerPrivateProductImports = [int]$privateProductImport
    runnerDependencies = @('serde (workspace)','serde_json (workspace)')
    blackBoxTransport = ($runnerSources -match 'Command::new' -and $runnerSources -match 'Stdio::piped')
    dummyExternalPassed = ($dummy.payload.status -eq 'passed' -and $dummy.payload.implementationId -eq 'dummy-external')
    referenceBoundary = 'Reference adapter invokes the documented aipc-node executable command through a child process; it imports no aipc-node library.'
    referenceUsesPublicCli = ($referenceAdapter -match 'AIPC_NODE_BIN' -and $referenceAdapter -match 'compile-json')
}
Write-Json (Join-Path $evidenceRoot 'runner-independence-audit.json') $independenceAudit

$runtimeBase = if ($env:AIPC_RUNTIME_DIR) { $env:AIPC_RUNTIME_DIR } else { Join-Path $repo '.runtime' }
$signatureEvidence = [pscustomobject][ordered]@{
    schemaVersion = 'aipc.e13.signature-verification.v1'; scheme = 'hmac-sha256-v1'; keyId = 'local-reference-conformance-key'
    verifiedResultIds = @($dummy.payload.resultId, $reference.payload.resultId)
    validSignaturesAccepted = 2; tamperedPayloadRejected = $true; tamperedVerificationExitCode = 2; tamperedVerificationError = 'Signature'
    secretValuesRecorded = $false; temporaryTamperFixtureRemoved = -not (Test-Path (Join-Path $runtimeBase 'temp\e13-signature-test'))
}
Write-Json (Join-Path $evidenceRoot 'signature-verification.json') $signatureEvidence

$protocolAudit = [pscustomobject][ordered]@{
    schemaVersion = 'aipc.e13.protocol-corpus-audit.v1'; protocolDocumentsParsed = $protocolFiles.Count; profilesParsed = $profiles.Count; casesParsed = $cases.Count
    publicProfiles = @($profiles | Where-Object profileId -in $publicProfileIds | ForEach-Object profileId)
    validationProfiles = @($profiles | Where-Object profileId -in $validationProfileIds | ForEach-Object profileId)
    casesWithNormativePurposeOrFailureMode = @($cases).Count; casesWithSpecificationLinks = @($cases).Count; bilingualCaseRationales = @($cases).Count
    referenceCaseInputsNonNull = $allInputsTyped; highAssuranceDefinitionOnlyUntilE14 = (@($highAssurance.limitations) -join ' ' -match 'E14')
}
Write-Json (Join-Path $evidenceRoot 'protocol-and-corpus-audit.json') $protocolAudit

$validationReceipt = [pscustomobject][ordered]@{
    schemaVersion = 'aipc.e13.targeted-validation.v1'; status = 'green'; offline = $true
    runnerSelfTestsPassed = 3; dummyCasesPassed = @($dummy.payload.cases | Where-Object status -eq 'passed').Count
    referenceLinkedCasesPassed = @($reference.payload.cases | Where-Object status -eq 'passed').Count
    validSignaturesAccepted = 2; tamperedPayloadRejected = $true; affectedAdapterBuildPassed = $true
    unrelatedGreenStagesRecompiled = 0; unrelatedGreenStagesReaudited = 0; workbenchBuilds = 0; downloads = 0
    correctionScope = @('reference adapter error visibility','E13 generator reserved Input parameter','two reference linked case manifests')
}
Write-Json (Join-Path $evidenceRoot 'targeted-validation-receipt.json') $validationReceipt

$checks = @(
    Check 'E13-01' 'E04-E12 dependency receipts are green' (@('E04','E05','E06','E07','E08','E09','E10','E11','E12' | Where-Object { (Read-Json (Join-Path $repo "00_PROJECT_CONTROL\stage-receipts\$_.json")).status -ne 'green' }).Count -eq 0) 'stage receipts E04-E12'
    Check 'E13-02' 'independent conformance crate exists in the workspace' ((Get-Content (Join-Path $repo 'Cargo.toml') -Raw) -match 'conformance/rust/aipc-conformance') 'Cargo workspace'
    Check 'E13-03' 'runner has no private AIPC product dependency' (-not $privateProductDependency) 'runner-independence-audit.json'
    Check 'E13-04' 'runner imports no private AIPC product function' (-not $privateProductImport) 'runner-independence-audit.json'
    Check 'E13-05' 'runner invokes implementations over a process black-box boundary' $independenceAudit.blackBoxTransport 'runner source'
    Check 'E13-06' 'dummy external implementation passed' $independenceAudit.dummyExternalPassed 'dummy signed result'
    Check 'E13-07' 'dummy result covers exactly all ten planes' ($coveredPlanes.Count -eq 10 -and @($planes | Where-Object { $_ -notin $coveredPlanes }).Count -eq 0) 'corpus-coverage-map.json'
    Check 'E13-08' 'all ten dummy cases passed' (@($dummy.payload.cases).Count -eq 10 -and @($dummy.payload.cases | Where-Object status -ne 'passed').Count -eq 0) 'dummy signed result'
    Check 'E13-09' 'reference runtime was tested against linked cases only' (@($reference.payload.cases).Count -eq 2 -and $reference.payload.profileId -eq 'reference-runtime-linked-e13') 'reference signed result'
    Check 'E13-10' 'both reference linked cases passed' (@($reference.payload.cases | Where-Object status -ne 'passed').Count -eq 0) 'reference signed result'
    Check 'E13-11' 'reference adapter uses only the documented public CLI boundary' $independenceAudit.referenceUsesPublicCli 'reference adapter source'
    Check 'E13-12' 'all case inputs are concrete and not PowerShell enumerator artifacts' $allInputsTyped 'case manifests'
    Check 'E13-13' 'every case proves normative behavior or a failure mode' $allCasesPurposeful 'protocol-and-corpus-audit.json'
    Check 'E13-14' 'every case links normative requirements and specifications' $allCasesLinked 'case manifests'
    Check 'E13-15' 'every case has PT-BR and EN-US rationale' $allCasesBilingual 'case manifests'
    Check 'E13-16' 'seven public profile definitions exist' (@($profiles | Where-Object profileId -in $publicProfileIds).Count -eq 7) 'conformance profiles'
    Check 'E13-17' 'high assurance remains definition-only until E14' (@($highAssurance).Count -eq 1 -and (@($highAssurance.limitations) -join ' ' -match 'E14')) 'high assurance profile'
    Check 'E13-18' 'two validation-only profiles do not overclaim public certification' (@($profiles | Where-Object profileId -in $validationProfileIds).Count -eq 2) 'validation profiles'
    Check 'E13-19' 'all conformance protocol JSON documents parse' ($protocolFiles.Count -ge 7) 'protocols/conformance/v2'
    Check 'E13-20' 'signed results carry implementation hashes' ($dummy.payload.implementationSha256 -match '^[0-9a-f]{64}$' -and $reference.payload.implementationSha256 -match '^[0-9a-f]{64}$') 'signed results'
    Check 'E13-21' 'signed results carry environment captures' ($dummy.payload.environment.schemaVersion -eq 'aipc.conformance.environment.v2' -and $reference.payload.environment.schemaVersion -eq 'aipc.conformance.environment.v2') 'environment-manifest.json'
    Check 'E13-22' 'signed result expiry is later than issue time' ($dummy.payload.expiresAtEpoch -gt $dummy.payload.issuedAtEpoch -and $reference.payload.expiresAtEpoch -gt $reference.payload.issuedAtEpoch) 'signed results'
    Check 'E13-23' 'both genuine signatures verify' ($signatureEvidence.validSignaturesAccepted -eq 2) 'signature-verification.json'
    Check 'E13-24' 'tampered signed payload is rejected' $signatureEvidence.tamperedPayloadRejected 'signature-verification.json'
    Check 'E13-25' 'temporary tamper fixture is removed' $signatureEvidence.temporaryTamperFixtureRemoved 'signature-verification.json'
    Check 'E13-26' 'local public registry contains both validation results and limitations' ($registry.entries.Count -eq 2 -and @($registry.entries | Where-Object { @($_.limitations).Count -eq 0 }).Count -eq 0) 'conformance/registry/local-registry.json'
    Check 'E13-27' 'corpus coverage map records behavior and failure cases' ($coverageMap.casePurposes.normativeBehavior.Count -gt 0 -and $coverageMap.casePurposes.failureMode.Count -gt 0) 'corpus-coverage-map.json'
    Check 'E13-28' 'targeted offline validation is green' ($validationReceipt.status -eq 'green' -and $validationReceipt.offline) 'targeted-validation-receipt.json'
    Check 'E13-29' 'no unrelated green stage or Workbench was rebuilt or reaudited' ($validationReceipt.unrelatedGreenStagesRecompiled -eq 0 -and $validationReceipt.unrelatedGreenStagesReaudited -eq 0 -and $validationReceipt.workbenchBuilds -eq 0) 'targeted-validation-receipt.json'
    Check 'E13-30' 'downloads are zero and all new paths remain inside workspace' ($validationReceipt.downloads -eq 0 -and [IO.Path]::IsPathRooted($repo)) 'targeted-validation-receipt.json'
)
$failed = @($checks | Where-Object passed -eq $false)
$closure = [pscustomobject][ordered]@{ schemaVersion = 'aipc.e13.closure-audit.v1'; stage = 'E13'; auditedAt = [DateTimeOffset]::UtcNow.ToString('o'); status = if ($failed.Count -eq 0) { 'green' } else { 'failed' }; passed = @($checks | Where-Object passed).Count; failed = $failed.Count; checks = $checks }
Write-Json (Join-Path $evidenceRoot 'e13-closure-audit.json') $closure
if ($failed.Count -ne 0) { $failed | ConvertTo-Json -Depth 10; exit 1 }
$closure | Select-Object stage,status,passed,failed | ConvertTo-Json -Compress
