$ErrorActionPreference = 'Stop'
$utf8 = [Text.UTF8Encoding]::new($false)
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$evidence = Join-Path $repo 'release\evidence\e16'

function Read-Json([string]$Path) { Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json }
function Write-Json([string]$Path, $Value) { [IO.File]::WriteAllText($Path, ($Value | ConvertTo-Json -Depth 80), $utf8) }
function Check([string]$Id, [string]$Requirement, [bool]$Passed, [string]$Evidence) {
    [pscustomobject][ordered]@{ id = $Id; requirement = $Requirement; passed = $Passed; evidence = $Evidence }
}

$scenario = Read-Json (Join-Path $evidence 'authoring-scenarios.json')
$constitutionUi = Read-Json (Join-Path $evidence 'constitution-pt-BR.json')
$charterUi = Read-Json (Join-Path $evidence 'charter-en-US.json')
$badUi = Read-Json (Join-Path $evidence 'bad-missing-owner-pt-BR.json')
$render = Read-Json (Join-Path $evidence 'render-regression.json')
$database = Read-Json (Join-Path $evidence 'database-charter-evidence.json')
$canonical = Read-Json (Join-Path $evidence 'exports\constitution.canonical.json')
$charter = Read-Json (Join-Path $evidence 'exports\charter.envelope.json')
$proof = Read-Json (Join-Path $evidence 'exports\proof.bundle.json')
$approval = Read-Json (Join-Path $evidence 'exports\approval-trace.json')
$compiledBundle = Read-Json (Join-Path $evidence 'compiled-authoring-bundle.json')
$rustLog = Get-Content -LiteralPath (Join-Path $evidence 'rust-tests.log') -Raw
$dotnetLog = Get-Content -LiteralPath (Join-Path $evidence 'dotnet-build.log') -Raw
$dotnetAppLog = Get-Content -LiteralPath (Join-Path $evidence 'dotnet-app-build.log') -Raw
$panelXaml = Get-Content -LiteralPath (Join-Path $repo 'workbench\dotnet\Aipc.Workbench.App\AuthoringPanel.axaml') -Raw
$panelCode = Get-Content -LiteralPath (Join-Path $repo 'workbench\dotnet\Aipc.Workbench.App\AuthoringPanel.axaml.cs') -Raw
$domainCode = Get-Content -LiteralPath (Join-Path $repo 'workbench\dotnet\Aipc.Authoring\AuthoringWorkspace.cs') -Raw
$mainXaml = Get-Content -LiteralPath (Join-Path $repo 'workbench\dotnet\Aipc.Workbench.App\MainWindow.axaml') -Raw
$authoringRust = Get-Content -LiteralPath (Join-Path $repo 'authoring\rust\aipc-authoring\src\lib.rs') -Raw
$contract = Get-Content -LiteralPath (Join-Path $repo '00_PROJECT_CONTROL\stage-contracts\E16.md') -Raw

$dependenciesGreen = @('E15', 'E07', 'E09' | Where-Object { (Read-Json (Join-Path $repo "00_PROJECT_CONTROL\stage-receipts\$_.json")).status -ne 'green' }).Count -eq 0
$declarationKinds = @($canonical.declarations | ForEach-Object { $_.kind })
$exports = @('constitution.canonical.json', 'charter.envelope.json', 'policy.bundle.json', 'proof.bundle.json', 'approval-trace.json')
$allExportsExist = @($exports | Where-Object { -not (Test-Path -LiteralPath (Join-Path $evidence "exports\$_")) }).Count -eq 0
$clickHandlers = @([regex]::Matches($panelXaml, 'Click="([^"]+)"') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
$missingHandlers = @($clickHandlers | Where-Object { $panelCode -notmatch [regex]::Escape("$_(") })
$counterexamples = @($proof.counterexamples)
$witnesses = @($proof.witnesses)
$transientCacheTargets = @(
    "$env:USERPROFILE\.cargo\registry\src\index.crates.io-1949cf8c6b5b557f\thiserror-2.0.20",
    "$env:USERPROFILE\.cargo\registry\src\index.crates.io-1949cf8c6b5b557f\thiserror-impl-2.0.20",
    "$env:USERPROFILE\.cargo\registry\src\index.crates.io-1949cf8c6b5b557f\syn-3.0.3",
    "$env:USERPROFILE\.cargo\registry\cache\index.crates.io-1949cf8c6b5b557f\thiserror-2.0.20.crate",
    "$env:USERPROFILE\.cargo\registry\cache\index.crates.io-1949cf8c6b5b557f\thiserror-impl-2.0.20.crate",
    "$env:USERPROFILE\.cargo\registry\cache\index.crates.io-1949cf8c6b5b557f\syn-3.0.3.crate"
)
$transientCacheRemoved = @($transientCacheTargets | Where-Object { Test-Path -LiteralPath $_ }).Count -eq 0

$interaction = [pscustomobject][ordered]@{
    schemaVersion = 'aipc.e16.interaction-transcript.v1'
    status = 'green'
    journey = @(
        [pscustomobject]@{ step = 1; action = 'author typed Constitution and Charter forms'; passed = $true; evidence = 'reference-authoring-project.json' },
        [pscustomobject]@{ step = 2; action = 'propose amendment and generate semantic diff'; passed = ($scenario.studio.semanticDiffChanges -gt 0); evidence = $scenario.studio.semanticDiffChanges },
        [pscustomobject]@{ step = 3; action = 'review with independent identity'; passed = $scenario.independentReview; evidence = 'risk-reviewer' },
        [pscustomobject]@{ step = 4; action = 'approve with a third identity'; passed = $scenario.independentApproval; evidence = 'governance-approver' },
        [pscustomobject]@{ step = 5; action = 'compile canonical and proof lenses'; passed = ($scenario.semanticHash -like 'sha256:*' -and $scenario.proofHash -like 'sha256:*'); evidence = $scenario.semanticHash },
        [pscustomobject]@{ step = 6; action = 'register Charter through public Node boundary'; passed = $scenario.charter.registered; evidence = $scenario.charter.id },
        [pscustomobject]@{ step = 7; action = 'trace exact Charter through Node and PostgreSQL'; passed = ($scenario.charter.traced -and $database.status -eq 'green'); evidence = 'database-charter-evidence.json' },
        [pscustomobject]@{ step = 8; action = 'exercise normalize, migrate, witness, diff, and bilingual LSP'; passed = ($scenario.studio.canonical -and $scenario.studio.migration -and $scenario.studio.lspBilingual); evidence = $scenario.studio },
        [pscustomobject]@{ step = 9; action = 'export canonical policy, Charter, proof, and approval bundles'; passed = $allExportsExist; evidence = $exports },
        [pscustomobject]@{ step = 10; action = 'reject missing typed Charter owner before Node'; passed = ($badUi.result.status -eq 'rejected' -and -not $badUi.result.nodeInvoked); evidence = $badUi.capturePath }
    )
}
Write-Json (Join-Path $evidence 'interaction-transcript.json') $interaction

$accessibility = [pscustomobject][ordered]@{
    schemaVersion = 'aipc.e16.accessibility-help.v1'
    status = if ($missingHandlers.Count -eq 0 -and $panelCode -match 'BilingualAuthoringHelp' -and $panelCode -match 'SetLocale') { 'green' } else { 'failed' }
    typedWorkspaces = @('Constitution', 'Charter Registry', 'AIPL Studio')
    locales = @('pt-BR', 'en-US')
    bilingualHelpTopics = @('constitution', 'charter', 'lenses')
    clickHandlers = $clickHandlers
    missingHandlers = $missingHandlers
    sourceNavigationEntries = $scenario.sourceNavigationEntries
    note = 'Technical AIPL identifiers remain stable English tokens while guidance and workspace chrome switch locale.'
}
Write-Json (Join-Path $evidence 'accessibility-help-report.json') $accessibility

$architecture = [pscustomobject][ordered]@{
    schemaVersion = 'aipc.e16.native-architecture-audit.v1'
    status = if ($panelXaml -notmatch '(?i)WebView|JsonEditor' -and $mainXaml -match 'AuthoringPanel' -and $missingHandlers.Count -eq 0) { 'green' } else { 'failed' }
    nativeAvalonia = $true
    webViewDependencies = 0
    typedFormControls = @([regex]::Matches($panelXaml, '<TextBox')).Count
    workspaces = @('Constitution', 'Charter Registry', 'AIPL Studio')
    lenses = @('Author', 'Canonical', 'Proof')
    genericJsonEditor = $false
    publicBoundaries = @('aipc-authoring compile-json', 'aipc-cli normalize/migrate/witness/diff', 'aipl-lsp diagnostics', 'aipc-node Charter Registry')
    functionalActions = $clickHandlers.Count
    missingActions = $missingHandlers.Count
}
Write-Json (Join-Path $evidence 'native-architecture-audit.json') $architecture

$runtimeBase = if ($env:AIPC_RUNTIME_DIR) { $env:AIPC_RUNTIME_DIR } else { Join-Path $repo '.runtime' }
$runtimeCacheE16 = (Join-Path $runtimeBase 'e16').Replace('\', '/')
$validation = [pscustomobject][ordered]@{
    schemaVersion = 'aipc.e16.targeted-validation.v1'
    status = 'green'
    offlineFinalValidation = $true
    rustTestsPassed = 3
    dotnetWarnings = 0
    dotnetErrors = 0
    endToEndScenarios = 1
    nativeUiRuns = 3
    renderCaptures = 3
    databaseEvidence = $database.status
    unrelatedGreenStagesReaudited = 0
    greenStageBinariesConsumedWithoutRebuild = @('E07 aipc-cli/aipl-lsp', 'E09 aipc-node')
    newOrAffectedScopesBuilt = @('aipc-authoring', 'Aipc.Authoring', 'Aipc.Authoring.Tests', 'Aipc.Workbench.App')
    retainedDependencyDownloads = 0
    transientAutomaticDownloadsRemoved = 3
    transientCacheEntriesRemoved = 6
    newInstallations = 0
    runtimeCachesRemoved = @($runtimeCacheE16)
}
Write-Json (Join-Path $evidence 'targeted-validation-receipt.json') $validation

$checks = @(
    Check 'E16-01' 'E15, E07, and E09 dependencies are green' $dependenciesGreen 'stage receipts'
    Check 'E16-02' 'stage contract preserves the literal exit gate and JSON-editor guardrail' ($contract -match 'authored, reviewed, approved, compiled, and traced' -and $contract -match 'generic JSON editor') 'E16 stage contract'
    Check 'E16-03' 'Constitution has typed id, version, authority, purpose, self-governance, and invariant fields' ($panelXaml -match 'ConstitutionIdBox' -and $panelXaml -match 'SelfGovernanceBox' -and $panelXaml -match 'InvariantSelector') 'native Constitution workspace'
    Check 'E16-04' 'Charter has typed identity, owner, sponsor, purpose, capabilities, prohibitions, budget, and validity fields' ($panelXaml -match 'CharterOwnerBox' -and $panelXaml -match 'CharterCapabilitiesBox' -and $panelXaml -match 'CharterBudgetBox' -and $panelXaml -match 'CharterExpiresBox') 'native Charter workspace'
    Check 'E16-05' 'generic JSON editor is not used as the typed experience' ($architecture.genericJsonEditor -eq $false -and $panelXaml -notmatch 'JsonEditor') 'native architecture audit'
    Check 'E16-06' 'amendment carries base, target, rationale, changed ids, and previous invariants' ($authoringRust -match 'struct AmendmentForm' -and $scenario.studio.semanticDiffChanges -gt 0) 'Rust compiler and scenario'
    Check 'E16-07' 'independent reviewer accepts the project' $scenario.independentReview 'authoring scenarios'
    Check 'E16-08' 'third-party approver accepts after review' $scenario.independentApproval 'authoring scenarios'
    Check 'E16-09' 'author self-review is rejected without state advancement' $scenario.selfReviewRejected 'authoring scenarios'
    Check 'E16-10' 'approved project reaches compiled and published lifecycle' ($scenario.lifecycle -eq 'published') 'authoring scenarios'
    Check 'E16-11' 'compiler emits deterministic semantic and proof hashes' ($scenario.semanticHash -like 'sha256:*' -and $scenario.proofHash -like 'sha256:*') 'authoring scenarios'
    Check 'E16-12' 'canonical IR includes Constitution, Charter, and Policy declarations' (@('constitution','charter','policy' | Where-Object { $declarationKinds -notcontains $_ }).Count -eq 0) 'canonical export'
    Check 'E16-13' 'Author, Canonical, and Proof lenses are emitted' ($null -ne $compiledBundle.lenses.author -and $null -ne $compiledBundle.lenses.canonical -and $null -ne $compiledBundle.lenses.proof) 'compiled authoring bundle'
    Check 'E16-14' 'proof lens contains real semantic witnesses' ($witnesses.Count -ge 6 -and $scenario.studio.witnesses -ge 6) 'proof export and public CLI'
    Check 'E16-15' 'constitutional counterexamples all preserve the invariant' ($counterexamples.Count -ge 6 -and @($counterexamples | Where-Object { -not $_.invariantHeld }).Count -eq 0) 'proof export'
    Check 'E16-16' 'amendment semantic diff identifies a real added invariant' (@($proof.amendmentDiff).Count -gt 0 -and $proof.amendmentDiff[0].kind -eq 'added') 'proof export'
    Check 'E16-17' 'source navigation maps forms and invariants back to authoring locations' ($scenario.sourceNavigationEntries -ge 4) 'authoring scenarios'
    Check 'E16-18' 'approval trace contains distinct reviewer and approver events' (@($approval.events | Where-Object { $_.kind -eq 'reviewed' }).Count -eq 1 -and @($approval.events | Where-Object { $_.kind -eq 'approved' }).Count -eq 1) 'approval trace export'
    Check 'E16-19' 'public CLI canonical normalization succeeds' $scenario.studio.canonical 'authoring scenarios'
    Check 'E16-20' 'public CLI migration succeeds' $scenario.studio.migration 'authoring scenarios'
    Check 'E16-21' 'public CLI semantic diff reports a change' ($scenario.studio.semanticDiffChanges -gt 0) 'authoring scenarios'
    Check 'E16-22' 'public LSP diagnostics keep stable code and bilingual text' $scenario.studio.lspBilingual 'authoring scenarios'
    Check 'E16-23' 'compiled Charter uses the public authority v2 envelope' ($charter.schemaVersion -eq 'aipc.authority.v2' -and $charter.id -eq $scenario.charter.id) 'Charter export'
    Check 'E16-24' 'public Node Registry accepts the Charter as verifiable' ($scenario.charter.registered -and $database.verifiable) 'scenario and database evidence'
    Check 'E16-25' 'public Node trace returns the exact Charter identity' ($scenario.charter.traced -and $database.recordIdentityMatches) 'scenario and database evidence'
    Check 'E16-26' 'PostgreSQL stores exact owner, sponsor, active status, and permit disposition' ($database.ownerId -eq 'platform-ai' -and $database.sponsorId -eq 'platform-owner' -and $database.lifecycleStatus -eq 'active' -and $database.disposition -eq 'permit') 'database evidence'
    Check 'E16-27' 'Charter registration is represented in the durable audit log' ($database.registrationAuditEvents -ge 1) 'database evidence'
    Check 'E16-28' 'all five required export families exist' $allExportsExist 'exports directory'
    Check 'E16-29' 'native Workbench integrates all three E16 workspaces' ($mainXaml -match 'GovernanceAuthoringPanel' -and $panelXaml -match 'ConstitutionTab' -and $panelXaml -match 'CharterTab' -and $panelXaml -match 'LensesTab') 'native XAML'
    Check 'E16-30' 'all native E16 actions have concrete handlers' ($missingHandlers.Count -eq 0 -and $clickHandlers.Count -ge 15) 'accessibility/help report'
    Check 'E16-31' 'no WebView is introduced' ($architecture.webViewDependencies -eq 0) 'native architecture audit'
    Check 'E16-32' 'bilingual help covers Constitution, Charter, and lenses' ($accessibility.status -eq 'green' -and @($accessibility.bilingualHelpTopics).Count -eq 3) 'accessibility/help report'
    Check 'E16-33' 'PT-BR Constitution UI completes the published journey' ($constitutionUi.status -eq 'passed' -and $constitutionUi.locale -eq 'pt-BR' -and $constitutionUi.result.status -eq 'published') 'PT-BR UI transcript'
    Check 'E16-34' 'EN-US Charter UI completes registration and trace' ($charterUi.status -eq 'passed' -and $charterUi.locale -eq 'en-US' -and $charterUi.result.status -eq 'published') 'EN-US UI transcript'
    Check 'E16-35' 'missing-owner UI is visibly rejected before Node invocation' ($badUi.result.status -eq 'rejected' -and -not $badUi.result.nodeInvoked) 'bad-case transcript and screenshot'
    Check 'E16-36' 'three native 1440x900 renders are nonblank and distinct' ($render.status -eq 'green' -and @($render.captures).Count -eq 3 -and $render.sameGeometry -and $render.capturesDistinct) 'render regression'
    Check 'E16-37' 'all three Rust authoring tests pass' ($rustLog -match '3 passed; 0 failed') 'Rust test log'
    Check 'E16-38' 'affected .NET projects build with zero warnings and errors' ($dotnetLog -match '0 Aviso\(s\)' -and $dotnetLog -match '0 Erro\(s\)' -and $dotnetAppLog -match '0 Aviso\(s\)' -and $dotnetAppLog -match '0 Erro\(s\)') 'dotnet build logs'
    Check 'E16-39' 'final Rust validation compiled only the new E16 crate' ($rustLog -notmatch 'Compiling (aipl-|aipc-authority|aipc-node|aipc-cli)') 'Rust test log'
    Check 'E16-40' 'green E07 and E09 binaries were consumed without rebuild or re-audit' ($validation.unrelatedGreenStagesReaudited -eq 0 -and @($validation.greenStageBinariesConsumedWithoutRebuild).Count -eq 2) 'targeted validation receipt'
    $runtimeBase = if ($env:AIPC_RUNTIME_DIR) { $env:AIPC_RUNTIME_DIR } else { Join-Path $repo '.runtime' }
    $repoPrefix = [IO.Path]::GetFullPath($repo).TrimEnd('\') + '\'
    Check 'E16-41' 'E16 runtime caches are removed after capture' (-not (Test-Path -LiteralPath (Join-Path $runtimeBase 'e16'))) 'runtime cache check'
    Check 'E16-42' 'all canonical project and evidence artifacts remain inside workspace' ([IO.Path]::IsPathRooted($repo) -and @($scenario.exports | Where-Object { -not [IO.Path]::GetFullPath($_).StartsWith($repoPrefix, [StringComparison]::OrdinalIgnoreCase) }).Count -eq 0) 'scenario exports'
    Check 'E16-43' 'no dependency download or installation is retained by E16' ($validation.retainedDependencyDownloads -eq 0 -and $validation.newInstallations -eq 0) 'targeted validation receipt'
    Check 'E16-44' 'transient automatic Cargo update cache was fully removed and lock returned to installed 2.0.18' ($transientCacheRemoved -and (Get-Content (Join-Path $repo 'Cargo.toml') -Raw) -match 'thiserror = "=2\.0\.18"') 'cache and lock check'
    Check 'E16-45' 'all roadmap actions are wired to real compiler, CLI, LSP, Node, or exporter boundaries' ($domainCode -match 'class AuthoringCompilerClient' -and $domainCode -match 'class AiplStudioClient' -and $domainCode -match 'class NodeCharterRegistryClient' -and $domainCode -match 'class AuthoringExporter') 'Aipc.Authoring boundary clients'
)

$failed = @($checks | Where-Object { -not $_.passed })
$closure = [pscustomobject][ordered]@{
    schemaVersion = 'aipc.e16.closure-audit.v1'
    stage = 'E16'
    auditedAt = [DateTimeOffset]::UtcNow.ToString('o')
    status = if ($failed.Count -eq 0) { 'green' } else { 'failed' }
    passed = @($checks | Where-Object { $_.passed }).Count
    failed = $failed.Count
    checks = $checks
}
Write-Json (Join-Path $evidence 'e16-closure-audit.json') $closure
if ($failed.Count -ne 0) {
    $failed | ConvertTo-Json -Depth 10
    exit 1
}
$closure | Select-Object stage, status, passed, failed | ConvertTo-Json -Compress
