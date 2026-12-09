$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$secretsDir = if ($env:AIPC_SECRETS_DIR) { $env:AIPC_SECRETS_DIR } elseif ($env:AIPC_RUNTIME_DIR) { Join-Path $env:AIPC_RUNTIME_DIR 'secrets' } else { Join-Path $repo '.runtime\secrets' }
New-Item -ItemType Directory -Force -Path $secretsDir | Out-Null
$path = Join-Path $secretsDir 'aipc-node-db.env'
$lines = if (Test-Path -LiteralPath $path) { @(Get-Content -LiteralPath $path) } else { @() }
if ($lines -notmatch '^AIPC_PLUGIN_TRUST_KEY=') {
    $bytes = [byte[]]::new(48)
    $generator = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $generator.GetBytes($bytes) } finally { $generator.Dispose() }
    $value = [Convert]::ToBase64String($bytes)
    [IO.File]::AppendAllText($path, "AIPC_PLUGIN_TRUST_KEY=$value`n", [Text.UTF8Encoding]::new($false))
    [pscustomobject]@{ created = $true; path = $path; keyValueDisclosed = $false } | ConvertTo-Json -Compress
} else {
    [pscustomobject]@{ created = $false; path = $path; keyValueDisclosed = $false } | ConvertTo-Json -Compress
}
