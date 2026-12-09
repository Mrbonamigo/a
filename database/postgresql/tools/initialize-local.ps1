param(
    [string]$PostgresHome = '',
    [string]$RuntimeRoot = '',
    [string]$SecretDirectory = '',
    [int]$Port = 55432
)

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
if ([string]::IsNullOrWhiteSpace($PostgresHome)) {
    $PostgresHome = if ($env:AIPC_POSTGRES_HOME) { $env:AIPC_POSTGRES_HOME } elseif ($env:AIPC_PG_BIN) { Split-Path -Parent $env:AIPC_PG_BIN } else { Join-Path $repo '.tools\postgres' }
}
if ([string]::IsNullOrWhiteSpace($RuntimeRoot)) {
    $RuntimeRoot = if ($env:AIPC_RUNTIME_DIR) { Join-Path $env:AIPC_RUNTIME_DIR 'postgresql-e08' } else { Join-Path $repo '.runtime\postgresql-e08' }
}
if ([string]::IsNullOrWhiteSpace($SecretDirectory)) {
    $SecretDirectory = if ($env:AIPC_SECRETS_DIR) { $env:AIPC_SECRETS_DIR } elseif ($env:AIPC_RUNTIME_DIR) { Join-Path $env:AIPC_RUNTIME_DIR 'secrets' } else { Join-Path $repo '.runtime\secrets' }
}
$RuntimeRoot = [IO.Path]::GetFullPath($RuntimeRoot).TrimEnd('\')
if ([IO.Path]::GetPathRoot($RuntimeRoot).TrimEnd('\') -eq $RuntimeRoot) {
    throw "RuntimeRoot cannot be a bare drive root: $RuntimeRoot"
}

$bin = Join-Path $PostgresHome 'bin'
$data = Join-Path $RuntimeRoot 'data'
$log = Join-Path $RuntimeRoot 'postgresql.log'
$secretFile = Join-Path $SecretDirectory 'aipc-node-db.env'
$initdb = Join-Path $bin 'initdb.exe'
$pgCtl = Join-Path $bin 'pg_ctl.exe'
$pgIsReady = Join-Path $bin 'pg_isready.exe'
$psql = Join-Path $bin 'psql.exe'

foreach ($required in @($initdb, $pgCtl, $pgIsReady, $psql)) {
    if (-not (Test-Path -LiteralPath $required)) { throw "Missing existing PostgreSQL binary: $required" }
}

New-Item -ItemType Directory -Path $RuntimeRoot -Force | Out-Null
New-Item -ItemType Directory -Path $SecretDirectory -Force | Out-Null

if (-not (Test-Path -LiteralPath (Join-Path $data 'PG_VERSION'))) {
    $adminBytes = New-Object byte[] 24
    $nodeBytes = New-Object byte[] 24
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($adminBytes)
    $rng.GetBytes($nodeBytes)
    $rng.Dispose()
    $adminPassword = [Convert]::ToBase64String($adminBytes).Replace('+','A').Replace('/','B').TrimEnd('=')
    $nodePassword = [Convert]::ToBase64String($nodeBytes).Replace('+','C').Replace('/','D').TrimEnd('=')
    $pwFile = Join-Path $RuntimeRoot 'init-password.tmp'
    [System.IO.File]::WriteAllText($pwFile, $adminPassword, [System.Text.UTF8Encoding]::new($false))
    & $initdb -D $data --username=aipc_admin --pwfile=$pwFile --auth-host=scram-sha-256 --auth-local=scram-sha-256 --encoding=UTF8 --locale=C
    if ($LASTEXITCODE -ne 0) { throw "initdb failed with $LASTEXITCODE" }
    Remove-Item -LiteralPath $pwFile -Force
    Add-Content -LiteralPath (Join-Path $data 'postgresql.conf') -Value "`nlisten_addresses = '127.0.0.1'`nport = $Port`npassword_encryption = 'scram-sha-256'`n"
    $secretLines = @(
        "AIPC_DB_HOST=127.0.0.1",
        "AIPC_DB_PORT=$Port",
        "AIPC_DB_NAME=aipc_e08",
        "AIPC_DB_USER=aipc_node",
        "AIPC_DB_PASSWORD=$nodePassword",
        "AIPC_DB_ADMIN_USER=aipc_admin",
        "AIPC_DB_ADMIN_PASSWORD=$adminPassword",
        "AIPC_PG_BIN=$bin",
        "AIPC_DB_DATA=$data"
    )
    [System.IO.File]::WriteAllLines($secretFile, $secretLines, [System.Text.UTF8Encoding]::new($false))
} elseif (-not (Test-Path -LiteralPath $secretFile)) {
    throw "Existing E08 cluster has no matching secret file; owner recovery is required."
}

$settings = @{}
foreach ($line in [System.IO.File]::ReadAllLines($secretFile)) {
    if ($line -match '^([^=]+)=(.*)$') { $settings[$matches[1]] = $matches[2] }
}
$env:PGPASSWORD = $settings['AIPC_DB_ADMIN_PASSWORD']
& $pgIsReady -h 127.0.0.1 -p $Port | Out-Null
if ($LASTEXITCODE -ne 0) {
    & $pgCtl start -D $data -l $log -w
    if ($LASTEXITCODE -ne 0) { throw "pg_ctl start failed with $LASTEXITCODE" }
}

$nodePassword = $settings['AIPC_DB_PASSWORD']
$roleSql = @"
DO `$`$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aipc_node') THEN
        CREATE ROLE aipc_node NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT LOGIN PASSWORD '$nodePassword';
    ELSE
        ALTER ROLE aipc_node NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
    END IF;
END `$`$;
"@
& $psql -h 127.0.0.1 -p $Port -U aipc_admin -d postgres -v ON_ERROR_STOP=1 -c $roleSql | Out-Null
if ($LASTEXITCODE -ne 0) { throw "role provisioning failed" }
$databaseExists = & $psql -h 127.0.0.1 -p $Port -U aipc_admin -d postgres -Atc "SELECT 1 FROM pg_database WHERE datname='aipc_e08'"
if ($databaseExists -ne '1') {
    & (Join-Path $bin 'createdb.exe') -h 127.0.0.1 -p $Port -U aipc_admin -O aipc_admin aipc_e08
    if ($LASTEXITCODE -ne 0) { throw "database provisioning failed" }
}
$hardeningSql = @"
ALTER DATABASE aipc_e08 OWNER TO aipc_admin;
REVOKE CREATE ON SCHEMA public FROM PUBLIC, aipc_node;
GRANT CONNECT ON DATABASE aipc_e08 TO aipc_node;
"@
& $psql -h 127.0.0.1 -p $Port -U aipc_admin -d aipc_e08 -v ON_ERROR_STOP=1 -c $hardeningSql | Out-Null
if ($LASTEXITCODE -ne 0) { throw "database privilege hardening failed" }
$env:PGPASSWORD = $null

[pscustomobject]@{
    PostgreSQL = (& (Join-Path $bin 'postgres.exe') --version)
    RuntimeRoot = $RuntimeRoot
    DataDirectory = $data
    Port = $Port
    Database = 'aipc_e08'
    Role = 'aipc_node'
    SecretFile = $secretFile
    Ready = $true
} | ConvertTo-Json
