$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$runtimeBase = if ($env:AIPC_RUNTIME_DIR) { $env:AIPC_RUNTIME_DIR } else { Join-Path $repo '.runtime' }
$secretsDir = if ($env:AIPC_SECRETS_DIR) { $env:AIPC_SECRETS_DIR } else { Join-Path $runtimeBase 'secrets' }
$tempParent = [IO.Path]::GetFullPath((Join-Path $runtimeBase 'temp')).TrimEnd('\') + '\'
$tempRoot = Join-Path $tempParent 'e14-plugin-negative'
$evidence = Join-Path $repo 'release\evidence\e14'
$cli = Join-Path $repo 'target\debug\aipc-assurance.exe'
$registry = Join-Path $repo 'conformance\trust\plugin-trust-registry.json'
$descriptor = Join-Path $repo 'plugins\samples\reference-redactor\descriptor.signed.json'
$artifact = Join-Path $repo 'plugins\samples\reference-redactor\plugin.json'
$sbom = Join-Path $repo 'plugins\samples\reference-redactor\sbom.cdx.json'
$envFile = Join-Path $secretsDir 'aipc-node-db.env'
Get-Content -LiteralPath $envFile | ForEach-Object { if ($_ -match '^([^#=]+)=(.*)$') { Set-Item -Path ("Env:" + $matches[1]) -Value $matches[2] } }
New-Item -ItemType Directory -Force -Path $tempRoot | Out-Null
try {
    Copy-Item -LiteralPath $artifact -Destination (Join-Path $tempRoot 'tampered-plugin.json')
    Add-Content -LiteralPath (Join-Path $tempRoot 'tampered-plugin.json') -Value ' ' -NoNewline
    & $cli plugin-verify $registry $descriptor (Join-Path $tempRoot 'tampered-plugin.json') $sbom (Join-Path $evidence 'plugin-artifact-tamper-verification.json') | Out-Null
    if ($LASTEXITCODE -eq 0) { throw 'tampered artifact was accepted' }

    Copy-Item -LiteralPath $sbom -Destination (Join-Path $tempRoot 'tampered-sbom.json')
    Add-Content -LiteralPath (Join-Path $tempRoot 'tampered-sbom.json') -Value ' ' -NoNewline
    & $cli plugin-verify $registry $descriptor $artifact (Join-Path $tempRoot 'tampered-sbom.json') (Join-Path $evidence 'plugin-sbom-tamper-verification.json') | Out-Null
    if ($LASTEXITCODE -eq 0) { throw 'tampered SBOM was accepted' }

    $revoked = Get-Content -LiteralPath $registry -Raw | ConvertFrom-Json
    $revoked.publishers[0].revoked = $true
    [IO.File]::WriteAllText((Join-Path $tempRoot 'revoked-registry.json'),($revoked|ConvertTo-Json -Depth 20),[Text.UTF8Encoding]::new($false))
    & $cli plugin-verify (Join-Path $tempRoot 'revoked-registry.json') $descriptor $artifact $sbom (Join-Path $evidence 'plugin-revoked-verification.json') | Out-Null
    if ($LASTEXITCODE -eq 0) { throw 'revoked publisher was accepted' }

    $forbidden = Get-Content -LiteralPath (Join-Path $repo 'plugins\samples\reference-redactor\descriptor.unsigned.json') -Raw | ConvertFrom-Json
    $forbidden.requestedCapabilities = @('evidence.redact','network.unrestricted')
    [IO.File]::WriteAllText((Join-Path $tempRoot 'forbidden-unsigned.json'),($forbidden|ConvertTo-Json -Depth 20),[Text.UTF8Encoding]::new($false))
    & $cli plugin-issue (Join-Path $tempRoot 'forbidden-unsigned.json') $artifact $sbom (Join-Path $tempRoot 'forbidden-signed.json') | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'forbidden fixture could not be issued' }
    & $cli plugin-verify $registry (Join-Path $tempRoot 'forbidden-signed.json') $artifact $sbom (Join-Path $evidence 'plugin-capability-verification.json') | Out-Null
    if ($LASTEXITCODE -eq 0) { throw 'ungranted capability was accepted' }

    $expected = @{
        'plugin-artifact-tamper-verification.json'='artifact_hash_mismatch';
        'plugin-sbom-tamper-verification.json'='sbom_hash_mismatch';
        'plugin-revoked-verification.json'='publisher_untrusted_or_revoked';
        'plugin-capability-verification.json'='capability_not_granted'
    }
    foreach ($name in $expected.Keys) {
        $result = Get-Content -LiteralPath (Join-Path $evidence $name) -Raw | ConvertFrom-Json
        if ($result.accepted -or $result.reasonCode -ne $expected[$name]) { throw "unexpected result in $name" }
    }
    [pscustomobject]@{ rejected = 4; expectedReasons = @($expected.Values | Sort-Object); secretValueDisclosed = $false } | ConvertTo-Json -Compress
} finally {
    if (Test-Path -LiteralPath $tempRoot) {
        $resolved = (Resolve-Path $tempRoot).Path
        if (-not $resolved.StartsWith($tempParent, [System.StringComparison]::OrdinalIgnoreCase)) { throw 'unsafe cleanup target' }
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
