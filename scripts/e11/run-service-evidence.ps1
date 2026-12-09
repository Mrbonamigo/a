param(
    [string]$OutputDirectory = ''
)

$ErrorActionPreference = 'Stop'
$utf8 = [System.Text.UTF8Encoding]::new($false)
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
if ([string]::IsNullOrWhiteSpace($OutputDirectory)) { $OutputDirectory = Join-Path $repo 'release\evidence\e11' }
$node = Join-Path $repo 'target\debug\aipc-node.exe'
$verifier = Join-Path $repo 'target\debug\aipc-evidence.exe'
$runtimeBase = if ($env:AIPC_RUNTIME_DIR) { $env:AIPC_RUNTIME_DIR } else { Join-Path $repo '.runtime' }
$secretsDir = if ($env:AIPC_SECRETS_DIR) { $env:AIPC_SECRETS_DIR } else { Join-Path $runtimeBase 'secrets' }
$secretFile = Join-Path $secretsDir 'aipc-node-db.env'
$artifactRoot = Join-Path $runtimeBase 'aipc-evidence\artifacts'
$bind = '127.0.0.1:48731'
$baseUri = "http://$bind"
$temporaryRoot = Join-Path $runtimeBase 'aipc-evidence\e11-service-run'

foreach ($line in [IO.File]::ReadAllLines($secretFile)) {
    if ($line.Trim().Length -eq 0 -or $line.TrimStart().StartsWith('#')) { continue }
    $separator = $line.IndexOf('=')
    if ($separator -gt 0) {
        $name = $line.Substring(0, $separator).Trim()
        $value = $line.Substring($separator + 1)
        [Environment]::SetEnvironmentVariable($name, $value, 'Process')
    }
}
$env:AIPC_NODE_BIND = $bind
$env:AIPC_EVIDENCE_ARTIFACT_ROOT = $artifactRoot

[IO.Directory]::CreateDirectory($OutputDirectory) | Out-Null
[IO.Directory]::CreateDirectory($temporaryRoot) | Out-Null
$stdout = Join-Path $temporaryRoot 'node.stdout.log'
$stderr = Join-Path $temporaryRoot 'node.stderr.log'
$now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$run = "e11-service-$now"
$subject = "subject:$run"
$claimId = "claim:$run"
$receiptId = "evidence:enforcement:$run"
$observationId = "evidence:independent:$run"
$tokenBytes = New-Object byte[] 48
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($tokenBytes)
$token = [Convert]::ToBase64String($tokenBytes)
$expiry = $now + 1800

function Write-JsonFile([string]$Path, $Value) {
    [IO.File]::WriteAllText($Path, ($Value | ConvertTo-Json -Depth 30), $utf8)
}

function Invoke-NodeApi([string]$Method, [string]$Path, $Body = $null) {
    $parameters = @{
        Method = $Method
        Uri = "$baseUri$Path"
        Headers = @{ Authorization = "Bearer $token" }
        UseBasicParsing = $true
    }
    if ($null -ne $Body) {
        $parameters.ContentType = 'application/json'
        $parameters.Body = ($Body | ConvertTo-Json -Depth 30 -Compress)
    }
    $response = Invoke-WebRequest @parameters
    return [pscustomobject]@{
        status = [int]$response.StatusCode
        body = $response.Content | ConvertFrom-Json
    }
}

$service = $null
try {
    & $node session-create "principal:$run" $token $expiry | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'session creation failed' }
    $service = Start-Process -FilePath $node -ArgumentList @('serve') -WindowStyle Hidden -PassThru -RedirectStandardOutput $stdout -RedirectStandardError $stderr

    $ready = $false
    foreach ($attempt in 1..40) {
        try {
            $health = Invoke-RestMethod -Method Get -Uri "$baseUri/health" -TimeoutSec 2
            if ($health.status -eq 'ready') { $ready = $true; break }
        } catch {
            Start-Sleep -Milliseconds 250
        }
    }
    if (-not $ready) { throw 'Node service did not become ready' }

    $requirementBase = @{
        maximumAgeSeconds = 300
        compatibleVerifierTypes = @('reference-observer-v1')
        independentVerifierRequired = $true
        minimumCount = 1
    }
    $claim = @{
        schemaVersion = 'aipc.claim.v2'
        claimId = $claimId
        statement = 'Critical governed action was enforced and independently observed'
        subjectId = $subject
        criticality = 'critical'
        requirements = @(
            ($requirementBase.Clone() + @{ evidenceType = 'enforcement_receipt' }),
            ($requirementBase.Clone() + @{ evidenceType = 'independent_observation' })
        )
        evidenceIds = @()
        incidentIds = @("incident:$run")
        state = 'unproven'
        proofGaps = @()
        limitations = @()
        evaluatedAtEpoch = $null
    }
    $registered = Invoke-NodeApi POST '/v2/claims' $claim
    $initial = Invoke-NodeApi POST "/v2/claims/$claimId/evaluate"

    $receipt = Invoke-NodeApi POST '/v2/evidence' @{
        evidenceId = $receiptId
        evidenceType = 'enforcement_receipt'
        subjectId = $subject
        claimIds = @($claimId)
        producerId = 'reference-enforcement-adapter'
        producerRole = 'enforcement_component'
        observedAtEpoch = $now
        expiresAtEpoch = $expiry
        incidentIds = @("incident:$run")
        payload = @{ adapter = 'reference'; outcome = 'applied'; obligationsCompleted = $true }
    }
    $afterReceipt = Invoke-NodeApi POST "/v2/claims/$claimId/evaluate"
    $receiptAttestation = Invoke-NodeApi POST "/v2/evidence/$receiptId/attest" @{
        attestationId = "attestation:receipt:$run"
        issuedAtEpoch = $now
        expiresAtEpoch = $expiry
    }
    $afterReceiptAttested = Invoke-NodeApi POST "/v2/claims/$claimId/evaluate"

    $observation = Invoke-NodeApi POST '/v2/evidence/collect' @{
        evidenceId = $observationId
        subjectId = $subject
        claimIds = @($claimId)
        observedAtEpoch = $now
        expiresAtEpoch = $expiry
        incidentIds = @("incident:$run")
        payload = @{ observer = 'reference-independent-collector'; enforcementSeen = $true; downstreamOutcome = 'expected' }
    }
    $observationAttestation = Invoke-NodeApi POST "/v2/evidence/$observationId/attest" @{
        attestationId = "attestation:observation:$run"
        issuedAtEpoch = $now
        expiresAtEpoch = $expiry
    }
    $verified = Invoke-NodeApi POST "/v2/claims/$claimId/evaluate"
    $bundleResponse = Invoke-NodeApi GET "/v2/proof-bundles/$claimId"

    $bundlePath = Join-Path $OutputDirectory 'service-proof-bundle.json'
    Write-JsonFile $bundlePath $bundleResponse.body.bundle
    $env:AIPC_EVIDENCE_VERIFY_AT_EPOCH = [string]$now
    $cliVerificationText = & $verifier verify-bundle $bundlePath
    if ($LASTEXITCODE -ne 0) { throw 'standalone proof bundle verifier rejected the service bundle' }
    $cliVerification = $cliVerificationText | ConvertFrom-Json

    $result = [ordered]@{
        schemaVersion = 'aipc.e11.service-evidence.v1'
        generatedAtEpoch = $now
        serviceReady = $ready
        databaseAuthoritative = [bool]$health.databaseAuthoritative
        requests = [ordered]@{
            claimRegistered = $registered.status
            receiptAppended = $receipt.status
            receiptAttested = $receiptAttestation.status
            independentObservationCollected = $observation.status
            independentObservationAttested = $observationAttestation.status
            proofBundleRead = $bundleResponse.status
        }
        claimProgression = @(
            @{ checkpoint = 'no_evidence'; state = $initial.body.state; gaps = @($initial.body.proofGaps).Count },
            @{ checkpoint = 'enforcement_receipt_only'; state = $afterReceipt.body.state; gaps = @($afterReceipt.body.proofGaps).Count },
            @{ checkpoint = 'receipt_independently_attested'; state = $afterReceiptAttested.body.state; gaps = @($afterReceiptAttested.body.proofGaps).Count },
            @{ checkpoint = 'typed_fresh_independent_evidence_complete'; state = $verified.body.state; gaps = @($verified.body.proofGaps).Count }
        )
        guardrails = [ordered]@{
            enforcementReceiptAloneVerified = ($afterReceipt.body.state -eq 'verified')
            receiptAttestationWithoutIndependentObservationVerified = ($afterReceiptAttested.body.state -eq 'verified')
            finalCriticalClaimVerified = ($verified.body.state -eq 'verified')
            proofBundleValid = [bool]$bundleResponse.body.verification.valid
            standaloneVerifierValid = [bool]$cliVerification.ok
            independentProducerRole = $observation.body.envelope.producerRole
            evidenceIncidentLinked = @($receipt.body.envelope.incidentIds).Contains("incident:$run")
        }
        identifiers = [ordered]@{
            claimId = $claimId
            subjectId = $subject
            receiptEvidenceId = $receiptId
            observationEvidenceId = $observationId
            bundleId = $bundleResponse.body.bundle.bundleId
        }
    }
    if ($result.claimProgression[0].state -ne 'unproven' -or
        $result.claimProgression[1].state -eq 'verified' -or
        $result.claimProgression[2].state -eq 'verified' -or
        -not $result.guardrails.finalCriticalClaimVerified -or
        -not $result.guardrails.proofBundleValid -or
        -not $result.guardrails.standaloneVerifierValid -or
        $result.guardrails.independentProducerRole -ne 'independent_collector') {
        throw 'E11 service gate failed'
    }
    Write-JsonFile (Join-Path $OutputDirectory 'service-runtime-evidence.json') $result
    $result | ConvertTo-Json -Depth 20
}
finally {
    if ($null -ne $service -and -not $service.HasExited) {
        Stop-Process -Id $service.Id -Force
        $service.WaitForExit()
    }
    foreach ($path in @($stdout, $stderr)) {
        if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force }
    }
    if (Test-Path -LiteralPath $temporaryRoot) {
        $remaining = @(Get-ChildItem -LiteralPath $temporaryRoot -Force)
        if ($remaining.Count -eq 0) { Remove-Item -LiteralPath $temporaryRoot -Force }
    }
}
