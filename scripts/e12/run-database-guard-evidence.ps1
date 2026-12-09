$ErrorActionPreference = 'Stop'
$utf8 = [System.Text.UTF8Encoding]::new($false)
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$outputDirectory = Join-Path $repo 'release\evidence\e12'
$serviceEvidence = Get-Content -LiteralPath (Join-Path $outputDirectory 'service-runtime-evidence.json') -Raw | ConvertFrom-Json
$runtimeBase = if ($env:AIPC_RUNTIME_DIR) { $env:AIPC_RUNTIME_DIR } else { Join-Path $repo '.runtime' }
$secretsDir = if ($env:AIPC_SECRETS_DIR) { $env:AIPC_SECRETS_DIR } else { Join-Path $runtimeBase 'secrets' }
$secretFile = Join-Path $secretsDir 'aipc-node-db.env'
$temporaryParent = [IO.Path]::GetFullPath((Join-Path $runtimeBase 'aipc-measurement')).TrimEnd('\') + '\'
$temporaryRoot = Join-Path $temporaryParent 'e12-db-guard'
foreach($line in [IO.File]::ReadAllLines($secretFile)){ if($line.Trim().Length -eq 0 -or $line.TrimStart().StartsWith('#')){continue}; $i=$line.IndexOf('='); if($i -gt 0){ [Environment]::SetEnvironmentVariable($line.Substring(0,$i).Trim(),$line.Substring($i+1),'Process') } }
$psql=Join-Path $env:AIPC_PG_BIN 'psql.exe'
[IO.Directory]::CreateDirectory($temporaryRoot) | Out-Null
$reportId=[string]$serviceEvidence.reports.authority.reportId
$eventId="event:authority:e12-service-$($serviceEvidence.generatedAtEpoch)"
function Invoke-PsqlText([string]$Name,[string]$Sql){
    $path=Join-Path $temporaryRoot "$Name.sql"; [IO.File]::WriteAllText($path,$Sql,$utf8); $env:PGPASSWORD=$env:AIPC_DB_PASSWORD
    $previous=$ErrorActionPreference; $ErrorActionPreference='Continue'
    try { $text=& $psql -X -q -t -A -v ON_ERROR_STOP=1 -h $env:AIPC_DB_HOST -p $env:AIPC_DB_PORT -U $env:AIPC_DB_USER -d $env:AIPC_DB_NAME -f $path 2>&1 | Out-String; $code=$LASTEXITCODE } finally { $ErrorActionPreference=$previous }
    [pscustomobject]@{exitCode=$code;text=$text.Trim()}
}
try {
    $escapedEvent=$eventId.Replace("'","''"); $escapedReport=$reportId.Replace("'","''")
    $eventUpdate=Invoke-PsqlText 'reject-telemetry-update' "UPDATE aipc.governance_telemetry SET source_id=source_id WHERE event_id='$escapedEvent';"
    $eventDelete=Invoke-PsqlText 'reject-telemetry-delete' "DELETE FROM aipc.governance_telemetry WHERE event_id='$escapedEvent';"
    $reportUpdate=Invoke-PsqlText 'reject-report-update' "UPDATE aipc.measure_reports SET state=state WHERE report_id='$escapedReport';"
    $reportDelete=Invoke-PsqlText 'reject-report-delete' "DELETE FROM aipc.measure_reports WHERE report_id='$escapedReport';"
    $query=Invoke-PsqlText 'counts' @"
SELECT json_build_object(
 'telemetryRows',(SELECT count(*) FROM aipc.governance_telemetry),
 'measureReportRows',(SELECT count(*) FROM aipc.measure_reports),
 'unknownReportRows',(SELECT count(*) FROM aipc.measure_reports WHERE state='unknown'),
 'verifiedUnknownRows',(SELECT count(*) FROM aipc.measure_reports WHERE state='verified' AND (report->'unknownReasons') <> '[]'::jsonb),
 'assuranceBindingRows',(SELECT count(*) FROM aipc.assurance_measure_bindings),
 'eventStillPresent',EXISTS(SELECT 1 FROM aipc.governance_telemetry WHERE event_id='$escapedEvent'),
 'reportStillPresent',EXISTS(SELECT 1 FROM aipc.measure_reports WHERE report_id='$escapedReport')
);
"@
    if($query.exitCode -ne 0){throw "count query failed: $($query.text)"}; $counts=$query.text|ConvertFrom-Json
    $result=[ordered]@{schemaVersion='aipc.e12.database-guard-evidence.v1';appendOnlyGuards=@{telemetryUpdateRejected=($eventUpdate.exitCode -ne 0 -and $eventUpdate.text -match 'AIPC-EVIDENCE-APPEND-ONLY');telemetryDeleteRejected=($eventDelete.exitCode -ne 0 -and $eventDelete.text -match 'AIPC-EVIDENCE-APPEND-ONLY');reportUpdateRejected=($reportUpdate.exitCode -ne 0 -and $reportUpdate.text -match 'AIPC-EVIDENCE-APPEND-ONLY');reportDeleteRejected=($reportDelete.exitCode -ne 0 -and $reportDelete.text -match 'AIPC-EVIDENCE-APPEND-ONLY')};authoritativeCounts=$counts}
    if(@($result.appendOnlyGuards.Values|Where-Object{-not $_}).Count -ne 0 -or -not $counts.eventStillPresent -or -not $counts.reportStillPresent -or [int]$counts.verifiedUnknownRows -ne 0 -or [int]$counts.assuranceBindingRows -lt 1){throw 'E12 database guard failed'}
    [IO.File]::WriteAllText((Join-Path $outputDirectory 'database-guard-evidence.json'),($result|ConvertTo-Json -Depth 15),$utf8); $result|ConvertTo-Json -Depth 15
} finally { Remove-Item Env:PGPASSWORD -ErrorAction SilentlyContinue; if(Test-Path -LiteralPath $temporaryRoot){$resolved=(Resolve-Path -LiteralPath $temporaryRoot).Path;if(-not $resolved.StartsWith($temporaryParent,[System.StringComparison]::OrdinalIgnoreCase)){throw 'unsafe cleanup target'};Remove-Item -LiteralPath $resolved -Recurse -Force} }
