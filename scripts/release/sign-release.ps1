<#
Signs the AIPC release governance artifacts with the v3 release keys.

  pwsh scripts/release/sign-release.ps1 -SecretsDir D:\aipc-keys

What it does, in order:
  1. builds the signer and the self-governance tool;
  2. creates the release key and the independent-verifier key in -SecretsDir if they do not
     exist yet (private keys never enter the repository; this script refuses a -SecretsDir
     inside it), and writes their PUBLIC trust stores to release/governance/trust/;
  3. regenerates the self-governance evidence from release/governance/aipc-self-governance.aipl;
  4. signs (release key), attests (independent key) and verifies against the public trust
     stores, re-hashing every signed file.

If the trust stores are already in the repository but a private key is missing from
-SecretsDir, the script stops: that means the key was lost (or -SecretsDir is wrong), and
replacing a published key must be a deliberate act (delete the trust store file and re-run).

Commit afterwards: release/governance/*.json, release/governance/trust/*.json and
release/evidence/e22/*.json.
#>
param(
  [Parameter(Mandatory = $true)][string]$SecretsDir
)
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
New-Item -ItemType Directory -Force -Path $SecretsDir | Out-Null
$secrets = (Resolve-Path $SecretsDir).Path
$separator = [IO.Path]::DirectorySeparatorChar
if (($secrets + $separator).StartsWith($repo + $separator, [StringComparison]::OrdinalIgnoreCase)) {
  throw "SecretsDir must be outside the repository ($repo)."
}

$trustDir = Join-Path $repo 'release\governance\trust'
New-Item -ItemType Directory -Force -Path $trustDir | Out-Null
$releaseKey = Join-Path $secrets 'aipc-release-v3-1.secret.json'
$independentKey = Join-Path $secrets 'aipc-independent-v3-1.secret.json'
$releaseTrust = Join-Path $trustDir 'release-trust-store.json'
$independentTrust = Join-Path $trustDir 'independent-trust-store.json'
$signerProject = Join-Path $repo 'release\dotnet\Aipc.Release.Signer'

function Invoke-Checked([string]$what, [scriptblock]$command) {
  & $command
  if ($LASTEXITCODE -ne 0) { throw "$what failed (exit $LASTEXITCODE)." }
}
function Invoke-Signer {
  $signerArgs = $args
  dotnet run --no-build -c Release --project $signerProject -- @signerArgs
  if ($LASTEXITCODE -ne 0) { throw "signer $($signerArgs[0]) failed (exit $LASTEXITCODE)." }
}

Push-Location $repo
try {
  Invoke-Checked 'signer build' { dotnet build $signerProject -c Release --nologo -v quiet }
  Invoke-Checked 'self-governance build' { cargo build --locked -p aipc-self-governance }

  foreach ($pair in @(
      @{ Key = $releaseKey; Trust = $releaseTrust; Command = 'keygen-release' },
      @{ Key = $independentKey; Trust = $independentTrust; Command = 'keygen-independent' })) {
    $hasKey = Test-Path -LiteralPath $pair.Key
    $hasTrust = Test-Path -LiteralPath $pair.Trust
    if (-not $hasKey -and $hasTrust) {
      throw "$($pair.Trust) is published but $($pair.Key) is missing. Wrong -SecretsDir, or the key was lost. To replace it on purpose, delete the trust store file and run again."
    }
    if (-not $hasKey) {
      Invoke-Signer $pair.Command $pair.Key $pair.Trust
      Write-Host "Created $($pair.Key). Back it up now (see docs/release/signing.md)." -ForegroundColor Yellow
    }
  }

  Invoke-Checked 'self-governance evidence' { cargo run --locked -q -p aipc-self-governance -- $repo }
  Invoke-Signer 'sign-release' $repo $releaseKey
  Invoke-Signer 'attest-independent' $repo $independentKey '--release-trust-store' $releaseTrust
  Invoke-Signer 'verify' (Join-Path $repo 'release\governance\signed-build-chain.json') '--release-trust-store' $releaseTrust '--independent-trust-store' $independentTrust '--repo-root' $repo
  Write-Host 'Release governance artifacts signed and verified. Commit release/governance and release/evidence/e22.' -ForegroundColor Green
}
finally { Pop-Location }
