$ErrorActionPreference='Stop'
$repo=(Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$secretsDir=if($env:AIPC_SECRETS_DIR){$env:AIPC_SECRETS_DIR}elseif($env:AIPC_RUNTIME_DIR){Join-Path $env:AIPC_RUNTIME_DIR 'secrets'}else{Join-Path $repo '.runtime\secrets'}
New-Item -ItemType Directory -Force -Path $secretsDir|Out-Null
$path=Join-Path $secretsDir 'aipc-node-db.env'
$lines=if(Test-Path -LiteralPath $path){[IO.File]::ReadAllLines($path)}else{@()}
if(-not($lines|Where-Object{$_-match'^AIPC_CONFORMANCE_SIGNING_KEY='})){
 $bytes=New-Object byte[] 48;[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes);$value=[Convert]::ToBase64String($bytes)
 [IO.File]::AppendAllText($path,"`nAIPC_CONFORMANCE_SIGNING_KEY=$value`n",[System.Text.UTF8Encoding]::new($false))
}
$present=[IO.File]::ReadAllLines($path)|Where-Object{$_-match'^AIPC_CONFORMANCE_SIGNING_KEY='}
if($present.Count-ne 1){throw 'conformance signing key count invalid'}
[pscustomobject]@{present=$true;path=$path;keyValueDisclosed=$false}|ConvertTo-Json
