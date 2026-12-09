import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';

const root = process.cwd();
const quick = process.argv.includes('--quick');
const cli = join(root, 'dist', 'apps', 'cli', 'src', 'index.js');
const artifactRoot = join(root, '.artifacts', 'baseline');
const commands = [];

if (!existsSync(cli)) {
  throw new Error('Missing compiled CLI. Run npm run build before scripts/smoke-test.mjs.');
}

rmSync(artifactRoot, { recursive: true, force: true });
mkdirSync(artifactRoot, { recursive: true });


function runWithExit(label, args, acceptableExitCodes, options = {}) {
  const startedAt = new Date().toISOString();
  const result = spawnSync(process.execPath, [cli, ...args], {
    cwd: root,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe']
  });
  if (!acceptableExitCodes.includes(result.status ?? 0)) {
    throw new Error(`${label} failed with exit ${result.status}: ${result.stderr || result.stdout}`);
  }
  const stdout = result.stdout ?? '';
  const outputPath = options.outputPath ? join(artifactRoot, options.outputPath) : undefined;
  if (outputPath) {
    mkdirSync(resolve(outputPath, '..'), { recursive: true });
    writeFileSync(outputPath, stdout, 'utf8');
  }
  commands.push({ label, args: ['node', relative(root, cli), ...args], startedAt, completedAt: new Date().toISOString(), exitCode: result.status ?? 0, outputPath: outputPath ? relative(root, outputPath) : undefined });
  return stdout;
}

function run(label, args, options = {}) {
  const startedAt = new Date().toISOString();
  const stdout = execFileSync(process.execPath, [cli, ...args], {
    cwd: root,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe']
  });
  const outputPath = options.outputPath ? join(artifactRoot, options.outputPath) : undefined;
  if (outputPath) {
    mkdirSync(resolve(outputPath, '..'), { recursive: true });
    writeFileSync(outputPath, stdout, 'utf8');
  }
  commands.push({ label, args: ['node', relative(root, cli), ...args], startedAt, completedAt: new Date().toISOString(), exitCode: 0, outputPath: outputPath ? relative(root, outputPath) : undefined });
  return stdout;
}

run('validate legacy finance policy', ['validate', 'examples/finance-transfer.aipl'], { outputPath: 'validate-finance.txt' });
run('validate AIPL v1 enterprise agent policy', ['validate', 'examples/agentic/enterprise-agent-v1.aipl'], { outputPath: 'validate-enterprise-agent-v1.txt' });
run('compile legacy finance policy', ['compile', 'examples/finance-transfer.aipl', '--out-dir', '.artifacts/baseline/finance-compile', '--stage', 'staging'], { outputPath: 'compile-finance.txt' });
run('compile AIPL v1 MCP policy', ['compile', 'examples/agentic/mcp-tool-governance-v1.aipl', '--out-dir', '.artifacts/baseline/mcp-compile', '--stage', 'staging'], { outputPath: 'compile-mcp-v1.txt' });
run('export agent permission graph', ['graph', 'examples/agentic/mcp-tool-governance-v1.aipl', '--out-dir', '.artifacts/baseline/mcp-graph', '--format', 'json,mermaid,dot', '--stage', 'staging'], { outputPath: 'graph-command.json' });
run('simulate blast radius scenario', ['blast-radius', 'examples/agentic/finance-agent-v1.aipl', '--scenario', 'examples/scenarios/finance-agent-blast-radius.json', '--out-dir', '.artifacts/baseline/finance-blast-radius', '--stage', 'production'], { outputPath: 'blast-radius-command.json' });
run('export runtime enforcement fabric', ['runtime-fabric', 'examples/agentic/mcp-tool-governance-v1.aipl', '--out-dir', '.artifacts/baseline/runtime-fabric', '--stage', 'production'], { outputPath: 'runtime-fabric-command.json' });
runWithExit('evaluate PDP batch decisions', ['batch-decide', 'examples/agentic/mcp-tool-governance-v1.aipl', '--input', 'examples/inputs/mcp-batch-decisions.json', '--out-dir', '.artifacts/baseline/pdp-batch', '--stage', 'production'], [0, 2], { outputPath: 'batch-decide-command.json' });
run('govern read-only MCP tool call', ['mcp-govern', 'examples/agentic/mcp-tool-governance-v1.aipl', '--input', 'examples/mcp/read-only-tool-call.json', '--out-dir', '.artifacts/baseline/mcp-governance', '--stage', 'production'], { outputPath: 'mcp-govern-command.json' });
run('evaluate governed finance decision', ['decide', 'examples/finance-transfer-v2.aipl', '--input', 'examples/inputs/finance-execution-approved.json', '--trace-out', '.artifacts/baseline/finance-approved-trace.json', '--stage', 'production'], { outputPath: 'finance-approved-decision.json' });
run('diff legacy finance policies', ['diff', 'examples/finance-transfer.aipl', 'examples/finance-transfer-v2.aipl'], { outputPath: 'finance-diff.json' });
run('migrate legacy finance policy to AIPL v1', ['migrate', 'examples/finance-transfer.aipl', '--from', 'v0', '--to', 'v1', '--out-dir', '.artifacts/baseline/migrations'], { outputPath: 'migrate-finance-v1.json' });
runWithExit('create governed production plan', ['plan', 'examples/finance-transfer.aipl', '--state', '.artifacts/baseline/state', '--out-dir', '.artifacts/baseline/plan', '--stage', 'production'], [2], { outputPath: 'plan-command.json' });
run('apply governed production plan', ['apply', '.artifacts/baseline/plan/plan.json', '--state', '.artifacts/baseline/state', '--approved-by', 'risk_manager', '--change-reason', 'Baseline plan/apply smoke test', '--actor', 'release_manager'], { outputPath: 'apply-command.json' });
run('verify no drift after apply', ['drift', 'examples/finance-transfer.aipl', '--state', '.artifacts/baseline/state', '--runtime', '.artifacts/baseline/plan/candidate-manifest.json', '--out-dir', '.artifacts/baseline/drift', '--stage', 'production'], { outputPath: 'drift-command.json' });
run('export expanded compliance library', ['compliance-library', 'examples/agentic/finance-agent-v1.aipl', '--out-dir', '.artifacts/baseline/finance-compliance-library', '--stage', 'production'], { outputPath: 'compliance-library-command.json' });
run('run policy test harness', ['test', 'examples/agentic/finance-agent-v1.aipl', '--tests', 'examples/tests/finance-agent.policy-tests.json', '--coverage', '--regression', '--out-dir', '.artifacts/baseline/finance-policy-tests', '--stage', 'production'], { outputPath: 'policy-test-command.json' });
runWithExit('run attack simulation lab', ['attack-sim', 'examples/agentic/mcp-tool-governance-v1.aipl', '--profile', 'buyer-demo', '--input', 'examples/attacks/owasp-agentic-demo.attack-scenarios.json', '--out-dir', '.artifacts/baseline/mcp-attack-sim', '--stage', 'production'], [0, 2], { outputPath: 'attack-sim-command.json' });
run('generate evidence room packets', ['evidence-room', 'examples/agentic/finance-agent-v1.aipl', '--input', 'examples/inputs/finance-execution-approved.json', '--tests', 'examples/tests/finance-agent.policy-tests.json', '--out-dir', '.artifacts/baseline/finance-evidence-room', '--stage', 'production'], { outputPath: 'evidence-room-command.json' });
run('generate premium command center', ['command-center', 'examples/agentic/mcp-tool-governance-v1.aipl', '--out-dir', '.artifacts/baseline/premium-command-center', '--stage', 'production'], { outputPath: 'command-center-command.json' });
run('generate guided onboarding', ['onboarding', 'examples/agentic/mcp-tool-governance-v1.aipl', '--out-dir', '.artifacts/baseline/guided-onboarding', '--stage', 'production'], { outputPath: 'guided-onboarding-command.json' });
run('generate demo scenario artifacts', ['demo-scenarios', 'examples/agentic/finance-agent-v1.aipl', '--out-dir', '.artifacts/baseline/demo-scenarios', '--stage', 'production'], { outputPath: 'demo-scenarios-command.json' });
run('list policy packs', ['pack', 'list', '--packs-dir', '.artifacts/baseline/packs'], { outputPath: 'policy-pack-list-command.json' });
run('install MCP policy pack', ['pack', 'install', 'mcp-server-hardening', '--packs-dir', '.artifacts/baseline/packs'], { outputPath: 'policy-pack-install-command.json' });
run('verify MCP policy pack', ['pack', 'verify', '.artifacts/baseline/packs/mcp-server-hardening'], { outputPath: 'policy-pack-verify-command.json' });
run('export config profile', ['config-profile', '--out-dir', '.artifacts/baseline/config-profile'], { outputPath: 'config-profile-command.json' });
runWithExit('generate security hardening report', ['security-hardening', 'examples/agentic/mcp-tool-governance-v1.aipl', '--out-dir', '.artifacts/baseline/security-hardening', '--stage', 'production'], [0, 3], { outputPath: 'security-hardening-command.json' });
runWithExit('generate enterprise deployment bundle', ['enterprise-deployment', 'examples/agentic/mcp-tool-governance-v1.aipl', '--out-dir', '.artifacts/baseline/enterprise-deployment', '--stage', 'production'], [0, 3], { outputPath: 'enterprise-deployment-command.json' });
run('generate final gate buyer room', ['final-gate', 'examples/agentic/mcp-tool-governance-v1.aipl', '--out-dir', '.artifacts/baseline/final-gate', '--stage', 'production'], { outputPath: 'final-gate-command.json' });

if (!quick) {
  run('export diligence package', ['diligence', 'examples/finance-transfer-v2.aipl', '--input', 'examples/inputs/finance-execution-approved.json', '--out-dir', '.artifacts/baseline/diligence', '--compare-to', 'examples/finance-transfer.aipl', '--stage', 'production', '--approved-by', 'manager,compliance_officer', '--change-reason', 'Baseline diligence smoke test'], { outputPath: 'diligence-command.txt' });
  run('record ledger decision', ['ledger-record', 'examples/finance-transfer-v2.aipl', '--input', 'examples/inputs/finance-execution-approved.json', '--ledger-dir', '.artifacts/baseline/ledger', '--system-id', 'finance_ai', '--stage', 'production', '--risk-class', 'high', '--actor', 'smoke_test'], { outputPath: 'ledger-record.json' });
  run('verify ledger', ['ledger-verify', '--ledger-dir', '.artifacts/baseline/ledger'], { outputPath: 'ledger-verification.json' });
  run('export ledger v2 checkpoint', ['ledger-v2-export', '--ledger-dir', '.artifacts/baseline/ledger', '--out-dir', '.artifacts/baseline/ledger-v2', '--scope', 'finance_ai', '--retention-days', '2555', '--legal-hold'], { outputPath: 'ledger-v2-export-command.json' });
  run('verify ledger v2 checkpoint', ['ledger-v2-verify', '--ledger-dir', '.artifacts/baseline/ledger', '--checkpoint', '.artifacts/baseline/ledger-v2/merkle-checkpoint.json'], { outputPath: 'ledger-v2-verification-command.json' });
}

function walk(dir) {
  const entries = [];
  if (!existsSync(dir)) return entries;
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    const stat = statSync(path);
    if (stat.isDirectory()) {
      entries.push(...walk(path));
    } else {
      const body = readFileSync(path);
      entries.push({
        path: relative(root, path),
        bytes: stat.size,
        sha256: createHash('sha256').update(body).digest('hex')
      });
    }
  }
  return entries.sort((left, right) => left.path.localeCompare(right.path));
}

const summary = {
  schemaVersion: 'aipc.smoke-test.v0.1',
  generatedAt: new Date().toISOString(),
  quick,
  commands,
  artifacts: walk(artifactRoot)
};
writeFileSync(join(artifactRoot, 'smoke-summary.json'), `${JSON.stringify(summary, null, 2)}\n`, 'utf8');
console.log(JSON.stringify({ ok: true, quick, commandCount: commands.length, artifactRoot: relative(root, artifactRoot), artifactCount: summary.artifacts.length }, null, 2));
