param(
    [string]$OutputDirectory = ''
)

$ErrorActionPreference = 'Stop'
$utf8 = [System.Text.UTF8Encoding]::new($false)
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
if ([string]::IsNullOrWhiteSpace($OutputDirectory)) { $OutputDirectory = Join-Path $repo 'release\evidence\e11' }
$node = Join-Path $repo 'target\debug\aipc-node.exe'
$migrations = Join-Path $repo 'database\postgresql\migrations'
$runtimeBase = if ($env:AIPC_RUNTIME_DIR) { $env:AIPC_RUNTIME_DIR } else { Join-Path $repo '.runtime' }
$secretsDir = if ($env:AIPC_SECRETS_DIR) { $env:AIPC_SECRETS_DIR } else { Join-Path $runtimeBase 'secrets' }
$secretFile = Join-Path $secretsDir 'aipc-node-db.env'
$temporaryParent = [IO.Path]::GetFullPath((Join-Path $runtimeBase 'aipc-evidence')).TrimEnd('\') + '\'
$temporaryRoot = Join-Path $temporaryParent 'e11-db-guard'
$serviceEvidencePath = Join-Path $OutputDirectory 'service-runtime-evidence.json'

foreach ($line in [IO.File]::ReadAllLines($secretFile)) {
    if ($line.Trim().Length -eq 0 -or $line.TrimStart().StartsWith('#')) { continue }
    $separator = $line.IndexOf('=')
    if ($separator -gt 0) {
        [Environment]::SetEnvironmentVariable($line.Substring(0, $separator).Trim(), $line.Substring($separator + 1), 'Process')
    }
}
$psql = Join-Path $env:AIPC_PG_BIN 'psql.exe'
$serviceEvidence = Get-Content -LiteralPath $serviceEvidencePath -Raw | ConvertFrom-Json
$evidenceId = [string]$serviceEvidence.identifiers.receiptEvidenceId
$escapedEvidenceId = $evidenceId.Replace("'", "''")
[IO.Directory]::CreateDirectory($temporaryRoot) | Out-Null

function Write-JsonFile([string]$Path, $Value) {
    [IO.File]::WriteAllText($Path, ($Value | ConvertTo-Json -Depth 20), $utf8)
}

function Invoke-PsqlText([string]$Name, [string]$Sql) {
    $path = Join-Path $temporaryRoot "$Name.sql"
    [IO.File]::WriteAllText($path, $Sql, $utf8)
    $env:PGPASSWORD = $env:AIPC_DB_PASSWORD
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $text = & $psql -X -q -t -A -v ON_ERROR_STOP=1 -h $env:AIPC_DB_HOST -p $env:AIPC_DB_PORT -U $env:AIPC_DB_USER -d $env:AIPC_DB_NAME -f $path 2>&1 | Out-String
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previousPreference
    }
    return [pscustomobject]@{ exitCode = $exitCode; text = $text.Trim() }
}

try {
    $migrationText = & $node db-migrate $migrations
    if ($LASTEXITCODE -ne 0) { throw 'idempotent migration check failed' }
    $migration = $migrationText | ConvertFrom-Json

    $update = Invoke-PsqlText 'reject-update' "UPDATE aipc.evidence_ledger SET subject_id = subject_id WHERE evidence_id = '$escapedEvidenceId';"
    $delete = Invoke-PsqlText 'reject-delete' "DELETE FROM aipc.evidence_ledger WHERE evidence_id = '$escapedEvidenceId';"
    $sequence = Invoke-PsqlText 'reject-sequence-gap' @"
INSERT INTO aipc.evidence_ledger(sequence,evidence_id,evidence_type,subject_id,producer_id,producer_role,payload_sha256,previous_entry_sha256,entry_sha256,observed_at,envelope)
SELECT coalesce(max(sequence),0)+2, 'evidence:sequence-gap:e11', 'artifact_integrity', 'subject:e11-db-guard', 'e11-db-guard', 'internal_service', repeat('0',64), max(entry_sha256), repeat('1',64), now(), '{}'::jsonb
FROM aipc.evidence_ledger;
"@
    $query = Invoke-PsqlText 'authoritative-counts' @"
SELECT json_build_object(
  'evidenceRows', (SELECT count(*) FROM aipc.evidence_ledger),
  'attestationRows', (SELECT count(*) FROM aipc.evidence_attestations),
  'claimRows', (SELECT count(*) FROM aipc.claim_ledger),
  'proofBundleRows', (SELECT count(*) FROM aipc.proof_bundles),
  'incidentLinksForReceipt', (SELECT count(*) FROM aipc.evidence_incident_links WHERE evidence_id = '$escapedEvidenceId'),
  'receiptStillPresent', EXISTS(SELECT 1 FROM aipc.evidence_ledger WHERE evidence_id = '$escapedEvidenceId')
);
"@
    if ($query.exitCode -ne 0) { throw "authoritative count query failed: $($query.text)" }
    $counts = $query.text | ConvertFrom-Json

    $result = [ordered]@{
        schemaVersion = 'aipc.e11.database-guard-evidence.v1'
        migrationIdempotence = [ordered]@{
            applied = @($migration.applied)
            skipped = @($migration.skipped)
            checksumFailures = @($migration.checksumFailures)
            migration005Skipped = @($migration.skipped).Contains('005_evidence_claim_ledger')
        }
        appendOnlyGuards = [ordered]@{
            updateRejected = ($update.exitCode -ne 0 -and $update.text -match 'AIPC-EVIDENCE-APPEND-ONLY')
            deleteRejected = ($delete.exitCode -ne 0 -and $delete.text -match 'AIPC-EVIDENCE-APPEND-ONLY')
            sequenceGapRejected = ($sequence.exitCode -ne 0 -and $sequence.text -match 'AIPC-EVIDENCE-SEQUENCE')
        }
        authoritativeCounts = $counts
    }
    if (-not $result.migrationIdempotence.migration005Skipped -or
        $result.migrationIdempotence.checksumFailures.Count -ne 0 -or
        -not $result.appendOnlyGuards.updateRejected -or
        -not $result.appendOnlyGuards.deleteRejected -or
        -not $result.appendOnlyGuards.sequenceGapRejected -or
        -not $counts.receiptStillPresent -or
        [int]$counts.incidentLinksForReceipt -lt 1) {
        throw 'E11 PostgreSQL guard gate failed'
    }
    Write-JsonFile (Join-Path $OutputDirectory 'database-guard-evidence.json') $result
    $result | ConvertTo-Json -Depth 20
}
finally {
    Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $temporaryRoot) {
        $resolved = (Resolve-Path -LiteralPath $temporaryRoot).Path
        if (-not $resolved.StartsWith($temporaryParent, [System.StringComparison]::OrdinalIgnoreCase)) { throw 'unsafe temporary cleanup target' }
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
