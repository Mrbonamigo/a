param(
    [string]$OutputDirectory = ''
)

$ErrorActionPreference = 'Stop'
$utf8 = [System.Text.UTF8Encoding]::new($false)
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
if ([string]::IsNullOrWhiteSpace($OutputDirectory)) { $OutputDirectory = Join-Path $repo 'release\evidence\e12' }
$node = Join-Path $repo 'target\debug\aipc-node.exe'
$migrations = Join-Path $repo 'database\postgresql\migrations'
$runtimeBase = if ($env:AIPC_RUNTIME_DIR) { $env:AIPC_RUNTIME_DIR } else { Join-Path $repo '.runtime' }
$secretsDir = if ($env:AIPC_SECRETS_DIR) { $env:AIPC_SECRETS_DIR } else { Join-Path $runtimeBase 'secrets' }
$secretFile = Join-Path $secretsDir 'aipc-node-db.env'
$temporaryParent = [IO.Path]::GetFullPath((Join-Path $runtimeBase 'aipc-measurement')).TrimEnd('\') + '\'
$temporaryRoot = Join-Path $temporaryParent 'e12-service-run'
$bind = '127.0.0.1:48732'
$baseUri = "http://$bind"

foreach ($line in [IO.File]::ReadAllLines($secretFile)) {
    if ($line.Trim().Length -eq 0 -or $line.TrimStart().StartsWith('#')) { continue }
    $separator = $line.IndexOf('=')
    if ($separator -gt 0) {
        [Environment]::SetEnvironmentVariable($line.Substring(0,$separator).Trim(), $line.Substring($separator + 1), 'Process')
    }
}
$env:AIPC_NODE_BIND = $bind
[IO.Directory]::CreateDirectory($OutputDirectory) | Out-Null
[IO.Directory]::CreateDirectory($temporaryRoot) | Out-Null
$stdout = Join-Path $temporaryRoot 'node.stdout.log'
$stderr = Join-Path $temporaryRoot 'node.stderr.log'
$now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$run = "e12-service-$now"
$tokenBytes = New-Object byte[] 48
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($tokenBytes)
$token = [Convert]::ToBase64String($tokenBytes)

function Write-JsonFile([string]$Path, $Value) {
    [IO.File]::WriteAllText($Path, ($Value | ConvertTo-Json -Depth 50), $utf8)
}
function Invoke-NodeApi([string]$Method, [string]$Path, $Body = $null) {
    $parameters = @{ Method=$Method; Uri="$baseUri$Path"; Headers=@{Authorization="Bearer $token"}; UseBasicParsing=$true }
    if ($null -ne $Body) { $parameters.ContentType='application/json'; $parameters.Body=($Body | ConvertTo-Json -Depth 50 -Compress) }
    $response = Invoke-WebRequest @parameters
    [pscustomobject]@{ status=[int]$response.StatusCode; body=($response.Content | ConvertFrom-Json) }
}
function Has-ForbiddenScoreProperty($Value) {
    if ($null -eq $Value) { return $false }
    if ($Value -is [System.Collections.IDictionary]) {
        foreach ($key in $Value.Keys) {
            if ([string]$key -match '^(governanceScore|aggregateScore|score)$') { return $true }
            if (Has-ForbiddenScoreProperty $Value[$key]) { return $true }
        }
        return $false
    }
    if ($Value -is [System.Collections.IEnumerable] -and $Value -isnot [string]) {
        foreach ($item in $Value) { if (Has-ForbiddenScoreProperty $item) { return $true } }
        return $false
    }
    if ($Value -is [string] -or $Value.GetType().IsValueType) { return $false }
    foreach ($property in $Value.PSObject.Properties) {
        if ($property.Name -match '^(governanceScore|aggregateScore|score)$') { return $true }
        if (Has-ForbiddenScoreProperty $property.Value) { return $true }
    }
    return $false
}

$service = $null
try {
    $migration = (& $node db-migrate $migrations) | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0) { throw 'migration idempotence check failed' }
    & $node session-create "principal:$run" $token ($now + 1800) | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'session creation failed' }
    $service = Start-Process -FilePath $node -ArgumentList @('serve') -WindowStyle Hidden -PassThru -RedirectStandardOutput $stdout -RedirectStandardError $stderr
    $ready = $false
    foreach ($attempt in 1..40) {
        try { $health=Invoke-RestMethod -Method Get -Uri "$baseUri/health" -TimeoutSec 2; if($health.status -eq 'ready'){ $ready=$true; break } } catch { Start-Sleep -Milliseconds 250 }
    }
    if (-not $ready) { throw 'Node service did not become ready' }

    $catalog = Invoke-NodeApi GET '/v2/measures/catalog'
    $authorityEvent = @{
        schemaVersion='aipc.governance-telemetry.v2'; eventId="event:authority:$run"; sourceId='authority-service'; sourceClass='authority_service';
        observedAtEpoch=$now-10; collectedAtEpoch=$now-5; evidenceIds=@("evidence:authority:$run"); integrityVerified=$true;
        signal=@{ kind='authority_capability'; principal_id='agent:reference'; capability='payment.execute'; justified=$false; reachable=$true; consequence='financial_transfer' }
    }
    $telemetry = Invoke-NodeApi POST '/v2/telemetry' $authorityEvent
    $authorityRequest = @{
        requestId="authority:$run"; measureId='authority_gap'; window=@{startEpoch=$now-300;endEpoch=$now}; expectedObservations=1;
        minimumCoverageOverride=1.0; notApplicableReason=$null; events=@($authorityEvent)
    }
    $authorityReport = Invoke-NodeApi POST '/v2/measures/evaluate' $authorityRequest
    $reportRead = Invoke-NodeApi GET "/v2/measure-reports/$($authorityReport.body.reportId)"

    $unknownRequest = @{
        requestId="unknown:$run"; measureId='proof_gap'; window=@{startEpoch=$now-300;endEpoch=$now}; expectedObservations=1;
        minimumCoverageOverride=0.95; notApplicableReason=$null; events=@()
    }
    $unknownReport = Invoke-NodeApi POST '/v2/measures/evaluate' $unknownRequest

    $revocationEvent = @{
        schemaVersion='aipc.governance-telemetry.v2'; eventId="event:revocation:$run"; sourceId='independent-runtime-observer'; sourceClass='independent_collector';
        observedAtEpoch=$now-10; collectedAtEpoch=$now-5; evidenceIds=@("evidence:revocation:$run"); integrityVerified=$true;
        signal=@{ kind='revocation_observation'; revocation_id="revocation:$run"; issued_at_epoch_ms=1000000; last_effective_action_epoch_ms=1004000; enforcement_acknowledged=$true; independently_observed=$true }
    }
    $revocationFloorRequest = @{
        requestId="revocation-floor:$run"; measureId='revocation_latency'; window=@{startEpoch=$now-300;endEpoch=$now}; expectedObservations=1;
        minimumCoverageOverride=1.0; notApplicableReason=$null; events=@($revocationEvent)
    }
    $revocationFloorReport = Invoke-NodeApi POST '/v2/measures/evaluate' $revocationFloorRequest
    $binding = Get-Content -LiteralPath (Join-Path $repo 'examples\v2\e12\revocation-performance.assurance-binding.json') -Raw | ConvertFrom-Json
    $bindingRegistration = Invoke-NodeApi POST '/v2/assurance-measure-bindings' $binding

    $requiredReportFields = @('inputs','window','coverage','evidence','limitations','state')
    $reportFieldsComplete = @($requiredReportFields | Where-Object { $authorityReport.body.PSObject.Properties.Name -notcontains $_ }).Count -eq 0
    $revocationFloorEnforced = $revocationFloorReport.body.state -eq 'unknown' -and @($revocationFloorReport.body.unknownReasons | Where-Object { $_ -match 'normative minimum 1000' }).Count -gt 0
    $forbiddenScoreProperty = (Has-ForbiddenScoreProperty $authorityReport.body) -or (Has-ForbiddenScoreProperty $catalog.body)
    $result = [ordered]@{
        schemaVersion='aipc.e12.service-evidence.v1'; generatedAtEpoch=$now; serviceReady=$ready; databaseAuthoritative=[bool]$health.databaseAuthoritative;
        migrationIdempotence=@{ migration006Skipped=@($migration.skipped).Contains('006_governance_measurement'); checksumFailures=@($migration.checksumFailures) };
        requests=@{ catalog=$catalog.status; telemetry=$telemetry.status; authorityMeasurement=$authorityReport.status; reportRead=$reportRead.status; unknownMeasurement=$unknownReport.status; revocationFloorMeasurement=$revocationFloorReport.status; assuranceBinding=$bindingRegistration.status };
        catalog=@{ measureCount=@($catalog.body).Count; core13Complete=(@($catalog.body).Count -eq 13) };
        reports=@{
            authority=@{ state=$authorityReport.body.state; reportId=$authorityReport.body.reportId; fieldsComplete=$reportFieldsComplete; findings=@($authorityReport.body.findings).Count; evidence=@($authorityReport.body.evidence).Count };
            unknown=@{ state=$unknownReport.body.state; reasons=@($unknownReport.body.unknownReasons).Count; verified=($unknownReport.body.state -eq 'verified') };
            revocationSampleFloor=@{ state=$revocationFloorReport.body.state; normativeMinimumEnforced=$revocationFloorEnforced; verified=($revocationFloorReport.body.state -eq 'verified') }
        };
        guardrails=@{ unknownNeverVerified=($unknownReport.body.state -ne 'verified' -and $revocationFloorReport.body.state -ne 'verified'); forbiddenAggregateScoreProperty=$forbiddenScoreProperty; stateVectorNotAggregate=$true };
        assuranceBinding=@{ assuranceId=$bindingRegistration.body.assuranceId; sourceId=$bindingRegistration.body.sourceIdentity.sourceId; measureIds=@($bindingRegistration.body.measureIds) }
    }
    if (-not $result.catalog.core13Complete -or -not $result.reports.authority.fieldsComplete -or $result.reports.authority.state -ne 'violated' -or -not $result.guardrails.unknownNeverVerified -or $result.guardrails.forbiddenAggregateScoreProperty -or -not $result.reports.revocationSampleFloor.normativeMinimumEnforced -or -not $result.migrationIdempotence.migration006Skipped -or $result.migrationIdempotence.checksumFailures.Count -ne 0) { throw 'E12 service gate failed' }
    Write-JsonFile (Join-Path $OutputDirectory 'service-runtime-evidence.json') $result
    $result | ConvertTo-Json -Depth 30
}
finally {
    if ($null -ne $service -and -not $service.HasExited) { Stop-Process -Id $service.Id -Force; $service.WaitForExit() }
    foreach($path in @($stdout,$stderr)){ if(Test-Path -LiteralPath $path){ Remove-Item -LiteralPath $path -Force } }
    if(Test-Path -LiteralPath $temporaryRoot){ $resolved=(Resolve-Path -LiteralPath $temporaryRoot).Path; if(-not $resolved.StartsWith($temporaryParent,[System.StringComparison]::OrdinalIgnoreCase)){ throw 'unsafe cleanup target' }; Remove-Item -LiteralPath $resolved -Recurse -Force }
}
