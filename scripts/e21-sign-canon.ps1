param([Parameter(Mandatory=$true)][string]$RepositoryRoot)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath $RepositoryRoot).Path
$workspace = Split-Path $root -Parent
$dotnet = Join-Path $workspace '.tools\dotnet\dotnet.exe'
if (-not (Test-Path -LiteralPath $dotnet)) { throw 'Local G: .NET SDK is unavailable.' }
$env:DOTNET_ROOT = Split-Path $dotnet -Parent
$env:DOTNET_CLI_HOME = Join-Path $workspace '.dotnet-local'
$env:NUGET_PACKAGES = Join-Path $workspace '.cache\nuget'
& $dotnet run --project (Join-Path $root 'canon\dotnet\Aipc.Canon.Signer\Aipc.Canon.Signer.csproj') -c Release --no-restore -- $root
if ($LASTEXITCODE -ne 0) { throw "Canon signer failed with exit code $LASTEXITCODE" }
