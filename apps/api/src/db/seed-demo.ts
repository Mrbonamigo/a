import { readFileSync, writeFileSync } from 'fs';
import { join, resolve } from 'path';
import { compilePolicySource } from '../../../../packages/compiler/src';
import { buildPlan } from '../../../../packages/plan-engine/src';
import { applyPlan, buildSeededDemoSummary, createLocalArtifactStore, createPostgresBackendProfile, createSqliteBackendProfile, writeSqliteStateSnapshot } from '../../../../packages/state-backend/src';
import { buildEvidenceRoomBundle } from '../../../../packages/evidence-room/src';
import { buildMcpToolCatalog } from '../../../../packages/mcp-gateway/src';

export interface SeedDemoOptions {
  rootDir?: string;
  stateDir?: string;
  artifactDir?: string;
  examples?: string[];
}

export interface SeedDemoResult {
  schemaVersion: 'aipc.seed-demo-result.v1';
  generatedAt: string;
  stateDir: string;
  artifactDir: string;
  policies: Array<{ name: string; version: string; planHash: string; manifestHash: string }>;
  sqliteProfilePath: string;
  postgresProfilePath: string;
  backupManifestPath: string;
  summaryPath: string;
}

const DEFAULT_EXAMPLES = [
  'examples/agentic/mcp-tool-governance-v1.aipl',
  'examples/demo-scenarios/external-email-agent-v1.aipl',
  'examples/agentic/enterprise-agent-v1.aipl',
  'examples/demo-scenarios/browser-saas-agent-v1.aipl'
];

export function seedDemoState(options: SeedDemoOptions = {}): SeedDemoResult {
  const root = resolve(options.rootDir ?? process.cwd());
  const stateDir = resolve(root, options.stateDir ?? '.aipc-demo-state');
  const artifactDir = resolve(root, options.artifactDir ?? 'storage/demo-artifacts');
  const store = createLocalArtifactStore({ root: artifactDir, defaultEncryptionMode: 'none' });
  const sqliteProfile = createSqliteBackendProfile(stateDir);
  const postgresProfile = createPostgresBackendProfile(join(stateDir, 'postgres-profile'));
  const policies: SeedDemoResult['policies'] = [];
  let agentCount = 0;
  let governedToolCount = 0;
  let evidenceBundleCount = 0;

  for (const relative of options.examples ?? DEFAULT_EXAMPLES) {
    const sourcePath = resolve(root, relative);
    const source = readFileSync(sourcePath, 'utf8');
    const compiled = compilePolicySource(source, { sourceName: relative, stage: 'production' });
    if (!compiled.ok) throw new Error(`Cannot seed demo policy ${relative}: compile failed.`);
    const plan = buildPlan({ candidate: compiled, stateDir, command: `seed-demo ${relative}` });
    const applied = applyPlan({ stateDir, plan, approvedBy: ['seed-demo-approver'], changeReason: 'Deterministic buyer review seed state.', actor: 'aipc-seed-demo' });
    const evidence = buildEvidenceRoomBundle({
      manifest: compiled.manifest,
      graph: compiled.graph,
      complianceReport: compiled.complianceReport,
      compileReport: compiled.report,
      blastRadius: compiled.blastRadius,
      uiMetadata: compiled.uiMetadata
    });
    const catalog = buildMcpToolCatalog(compiled.manifest, { allowedServers: ['trusted_mcp_server', 'finance_mcp_server'] });
    store.writeJsonArtifact(`policies/${compiled.manifest.policyName}/${compiled.manifest.version}/source.aipl.json`, { sourceName: relative, sourceHash: applied.appliedVersion.manifestHash }, { kind: 'policy-source', metadata: { policyName: compiled.manifest.policyName } });
    store.writeJsonArtifact(`policies/${compiled.manifest.policyName}/${compiled.manifest.version}/manifest.json`, compiled.manifest, { kind: 'compiled-manifest', metadata: { policyName: compiled.manifest.policyName } });
    store.writeJsonArtifact(`plans/${plan.planId}.json`, plan, { kind: 'plan', metadata: { policyName: compiled.manifest.policyName } });
    store.writeJsonArtifact(`evidence/${compiled.manifest.policyName}/${compiled.manifest.version}/buyer-bundle.json`, evidence, { kind: 'evidence-bundle', redactionProfile: 'buyer', metadata: { policyName: compiled.manifest.policyName } });
    policies.push({ name: compiled.manifest.policyName, version: compiled.manifest.version, planHash: plan.planHash, manifestHash: applied.appliedVersion.manifestHash });
    agentCount += compiled.graph.summary.agentCount;
    governedToolCount += catalog.tools.length;
    evidenceBundleCount += 1;
  }

  const manifest = store.manifest();
  const backupPayload = { schemaVersion: 'aipc.seed-demo-backup.v1', stateDir, artifactManifest: manifest, policies };
  const backupRef = store.writeJsonArtifact('backups/seed-demo-backup.json', backupPayload, { kind: 'backup' });
  const backupManifestPath = join(artifactDir, 'artifact-manifest.json');
  writeFileSync(backupManifestPath, `${JSON.stringify(store.manifest(), null, 2)}\n`, 'utf8');
  const summary = buildSeededDemoSummary({ stateDir, policyCount: policies.length, agentCount, governedToolCount, evidenceBundleCount });
  const summaryPath = join(stateDir, 'seed-demo-summary.json');
  writeFileSync(summaryPath, `${JSON.stringify({ ...summary, backupKey: backupRef.key }, null, 2)}\n`, 'utf8');
  writeSqliteStateSnapshot(stateDir);

  return {
    schemaVersion: 'aipc.seed-demo-result.v1',
    generatedAt: new Date().toISOString(),
    stateDir,
    artifactDir,
    policies,
    sqliteProfilePath: join(sqliteProfile.root, 'sqlite-profile.json'),
    postgresProfilePath: join(postgresProfile.root, 'postgres-profile.json'),
    backupManifestPath,
    summaryPath
  };
}

if (require.main === module) {
  const result = seedDemoState();
  console.log(JSON.stringify(result, null, 2));
}
