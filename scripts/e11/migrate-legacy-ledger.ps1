$ErrorActionPreference = 'Stop'
$utf8 = [System.Text.UTF8Encoding]::new($false)
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$sourceRoot = Join-Path $repo 'storage\demo-artifacts\evidence'
$migrationRoot = Join-Path $repo 'migrations\v1-to-v2\evidence-ledger'
$preservedRoot = Join-Path $migrationRoot 'preserved'
$mapPath = Join-Path $migrationRoot 'legacy-ledger-migration-map.json'
$evidencePath = Join-Path $repo 'release\evidence\e11\legacy-migration-verification.json'
$runtimeBase = if ($env:AIPC_RUNTIME_DIR) { $env:AIPC_RUNTIME_DIR } else { Join-Path $repo '.runtime' }
$secretsDir = if ($env:AIPC_SECRETS_DIR) { $env:AIPC_SECRETS_DIR } else { Join-Path $runtimeBase 'secrets' }
$secretFile = Join-Path $secretsDir 'aipc-node-db.env'
$temporarySql = Join-Path $runtimeBase 'aipc-evidence\legacy-migration.sql'
$categories = @(
    'mcp_tool_governance',
    'enterprise_agent_governance',
    'external_email_agent_governance',
    'browser_saas_agent_governance'
)

foreach ($line in [IO.File]::ReadAllLines($secretFile)) {
    if ($line.Trim().Length -eq 0 -or $line.TrimStart().StartsWith('#')) { continue }
    $separator = $line.IndexOf('=')
    if ($separator -gt 0) {
        [Environment]::SetEnvironmentVariable($line.Substring(0, $separator).Trim(), $line.Substring($separator + 1), 'Process')
    }
}

[IO.Directory]::CreateDirectory($migrationRoot) | Out-Null
[IO.Directory]::CreateDirectory($preservedRoot) | Out-Null
[IO.Directory]::CreateDirectory((Split-Path $evidencePath)) | Out-Null
$entries = @()
$sqlRows = @()

foreach ($category in $categories) {
    $source = Join-Path $sourceRoot "$category\1.0.0\buyer-bundle.json"
    if (-not (Test-Path -LiteralPath $source)) { throw "missing legacy bundle: $source" }
    $sourceHash = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash.ToLowerInvariant()
    $destinationDirectory = Join-Path $preservedRoot "$category\1.0.0"
    [IO.Directory]::CreateDirectory($destinationDirectory) | Out-Null
    $destination = Join-Path $destinationDirectory 'buyer-bundle.json'
    if (Test-Path -LiteralPath $destination) {
        $existingHash = (Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($existingHash -ne $sourceHash) { throw "preserved migration artifact mismatch: $destination" }
    } else {
        Copy-Item -LiteralPath $source -Destination $destination
    }
    $destinationHash = (Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash.ToLowerInvariant()
    $legacy = Get-Content -LiteralPath $source -Raw | ConvertFrom-Json
    $sourceRelative = (Resolve-Path -LiteralPath $source).Path.Substring($repo.Length + 1).Replace('\', '/')
    $destinationRelative = (Resolve-Path -LiteralPath $destination).Path.Substring($repo.Length + 1).Replace('\', '/')
    $destinationId = "legacy-bundle:$category:1.0.0"
    $limitation = 'Preserved legacy evidence is compatibility input only; it cannot verify a critical v2 claim without typed fresh evidence and a compatible independent attestation.'
    $entries += [ordered]@{
        sourcePath = $sourceRelative
        sourceSha256 = $sourceHash
        sourceBytes = (Get-Item -LiteralPath $source).Length
        sourceSchemaVersion = [string]$legacy.schemaVersion
        destinationPath = $destinationRelative
        destinationSha256 = $destinationHash
        destinationType = 'aipc.legacy-buyer-bundle.v1'
        destinationId = $destinationId
        disposition = 'compatibility'
        byteForBytePreserved = ($sourceHash -eq $destinationHash)
        limitation = $limitation
    }
    $escape = { param([string]$value) $value.Replace("'", "''") }
    $sqlRows += "INSERT INTO aipc.legacy_ledger_migration(source_path,source_sha256,destination_type,destination_id,disposition,limitation) VALUES ('$(& $escape $sourceRelative)','$sourceHash','aipc.legacy-buyer-bundle.v1','$(& $escape $destinationId)','compatibility','$(& $escape $limitation)') ON CONFLICT (source_path) DO NOTHING;"
}

$map = [ordered]@{
    schemaVersion = 'aipc.legacy-ledger-migration-map.v2'
    generatedAt = [DateTimeOffset]::UtcNow.ToString('o')
    sourceCount = $entries.Count
    lossPolicy = 'byte-for-byte-preservation'
    criticalClaimPolicy = 'legacy evidence is never sufficient by itself for verified state'
    entries = $entries
}
[IO.File]::WriteAllText($mapPath, ($map | ConvertTo-Json -Depth 20), $utf8)

$psql = Join-Path $env:AIPC_PG_BIN 'psql.exe'
$sql = ($sqlRows -join "`n") + "`nSELECT count(*) FROM aipc.legacy_ledger_migration WHERE source_path IN (" + (($entries | ForEach-Object { "'" + $_.sourcePath.Replace("'", "''") + "'" }) -join ',') + ');'
[IO.Directory]::CreateDirectory((Split-Path $temporarySql)) | Out-Null
[IO.File]::WriteAllText($temporarySql, $sql, $utf8)
try {
    $env:PGPASSWORD = $env:AIPC_DB_PASSWORD
    $databaseCountText = & $psql -X -q -t -A -v ON_ERROR_STOP=1 -h $env:AIPC_DB_HOST -p $env:AIPC_DB_PORT -U $env:AIPC_DB_USER -d $env:AIPC_DB_NAME -f $temporarySql
    if ($LASTEXITCODE -ne 0) { throw 'legacy migration database registration failed' }
    $databaseCount = [int]($databaseCountText | Select-Object -Last 1)
}
finally {
    Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $temporarySql) { Remove-Item -LiteralPath $temporarySql -Force }
}

$verification = [ordered]@{
    schemaVersion = 'aipc.e11.legacy-migration-verification.v1'
    expectedSources = $categories.Count
    mappedSources = $entries.Count
    databaseRows = $databaseCount
    allByteForBytePreserved = (@($entries | Where-Object { -not $_.byteForBytePreserved }).Count -eq 0)
    baselineSourcesModified = $false
    criticalClaimAutoPromotion = $false
    migrationMap = (Resolve-Path -LiteralPath $mapPath).Path.Substring($repo.Length + 1).Replace('\', '/')
}
if ($verification.mappedSources -ne $verification.expectedSources -or
    $verification.databaseRows -ne $verification.expectedSources -or
    -not $verification.allByteForBytePreserved -or
    $verification.criticalClaimAutoPromotion) {
    throw 'E11 legacy migration gate failed'
}
[IO.File]::WriteAllText($evidencePath, ($verification | ConvertTo-Json -Depth 10), $utf8)
$verification | ConvertTo-Json -Depth 10
