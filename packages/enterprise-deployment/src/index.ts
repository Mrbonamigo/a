import { mkdirSync, writeFileSync } from 'fs';
import { dirname, join } from 'path';
import { CompileSuccess } from '../../compiler/src';
import { AipcConfigProfile, AipcRuntimeConfig, buildConfigProfile, renderEnvTemplate } from '../../config/src';
import { SecurityHardeningReport, buildSecurityHardeningReport, renderSecurityChecklist, renderThreatModel } from '../../security/src';
import { buildCommandCenterApiRoutes } from '../../ui-command-center/src';

export interface EnterpriseDeploymentBundle {
  schemaVersion: 'aipc.enterprise-deployment.v1';
  generatedAt: string;
  policyName: string;
  policyVersion: string;
  environment: string;
  configProfile: AipcConfigProfile;
  securityReport: SecurityHardeningReport;
  deploymentManifest: {
    services: Array<{ name: string; purpose: string; port?: number; healthcheck: string; persistence: string[] }>;
    dataStores: Array<{ name: string; default: boolean; optional: boolean; notes: string }>;
    bootOrder: string[];
    requiredSecrets: string[];
    apiRoutes: ReturnType<typeof buildCommandCenterApiRoutes>;
  };
  dockerCompose: string;
  migrationPlanSql: string;
  operationalRunbook: string;
  backupRestoreRunbook: string;
  buyerExplanation: {
    proves: string;
    howToInterpret: string;
    nextExport: string;
  };
}

export function buildEnterpriseDeploymentBundle(input: {
  compiled: CompileSuccess;
  env?: Record<string, string | undefined>;
  config?: AipcRuntimeConfig;
  generatedAt?: string;
}): EnterpriseDeploymentBundle {
  const configProfile = input.config ? buildConfigProfileFromConfig(input.config) : buildConfigProfile(input.env);
  const securityReport = buildSecurityHardeningReport({
    config: configProfile.config,
    manifest: input.compiled.manifest,
    graph: input.compiled.graph,
    generatedAt: input.generatedAt
  });

  return {
    schemaVersion: 'aipc.enterprise-deployment.v1',
    generatedAt: input.generatedAt ?? new Date().toISOString(),
    policyName: input.compiled.manifest.policyName,
    policyVersion: input.compiled.manifest.version,
    environment: configProfile.config.environment,
    configProfile,
    securityReport,
    deploymentManifest: {
      services: [
        { name: 'api', purpose: 'PDP, evidence, registry, graph, compliance and command-center API surface.', port: configProfile.config.api.port, healthcheck: 'GET /health', persistence: ['database', 'object-storage', 'ledger'] },
        { name: 'web', purpose: 'Buyer-safe Command Center preview and guided demo surface.', port: configProfile.config.web.port, healthcheck: 'GET /', persistence: [] },
        { name: 'db', purpose: 'Postgres optional state store for shared enterprise demo; SQLite remains the local default.', port: 5432, healthcheck: 'pg_isready', persistence: ['postgres-volume'] },
        { name: 'object-storage', purpose: 'Optional evidence/ledger artifact storage with WORM-compatible path.', port: 9000, healthcheck: 'storage provider specific', persistence: ['object-storage-volume'] }
      ],
      dataStores: [
        { name: 'SQLite', default: true, optional: false, notes: 'Default local/offline buyer demo store. Best for private review rooms and portable diligence.' },
        { name: 'Postgres', default: false, optional: true, notes: 'Use for shared enterprise demos, multi-user workflows and buyer technical validation.' },
        { name: 'Object storage', default: false, optional: true, notes: 'Use S3/R2/minio-compatible storage for large evidence bundles, WORM mode and legal hold workflows.' }
      ],
      bootOrder: ['db optional', 'object-storage optional', 'api', 'web', 'smoke test'],
      requiredSecrets: ['AIPC_ENCRYPTION_KEY', 'AIPC_JWT_SECRET', 'DATABASE_URL when Postgres is enabled', 'object storage credentials when object storage is enabled'],
      apiRoutes: buildCommandCenterApiRoutes()
    },
    dockerCompose: renderDockerCompose(configProfile.config),
    migrationPlanSql: renderMigrationPlanSql(),
    operationalRunbook: renderOperationalRunbook(input.compiled.manifest.policyName, configProfile.config),
    backupRestoreRunbook: renderBackupRestoreRunbook(configProfile.config),
    buyerExplanation: {
      proves: 'AIPC has moved beyond dev-only CLI surfaces into a concrete enterprise deployment contract with config validation, security controls, containers, database plan and runbooks.',
      howToInterpret: 'Use readiness status and config findings first. Then review docker-compose.yml, migration plan, RBAC, audit catalog and threat model before any buyer-hosted demo.',
      nextExport: 'deployment-runbook.md'
    }
  };
}

export function writeEnterpriseDeploymentArtifacts(bundle: EnterpriseDeploymentBundle, outDir: string): string[] {
  mkdirSync(outDir, { recursive: true });
  const written: string[] = [];
  const write = (fileName: string, body: string): void => {
    const path = join(outDir, fileName);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, body, 'utf8');
    written.push(path);
  };

  write('enterprise-deployment-bundle.json', `${JSON.stringify(bundle, null, 2)}\n`);
  write('.env.example', bundle.configProfile.envTemplate);
  write('.env.docker.example', bundle.configProfile.dockerEnvTemplate);
  write('docker-compose.yml', bundle.dockerCompose);
  write('deployment-runbook.md', bundle.operationalRunbook);
  write('backup-restore-runbook.md', bundle.backupRestoreRunbook);
  write('migration-plan.sql', bundle.migrationPlanSql);
  write('security/security-hardening-report.json', `${JSON.stringify(bundle.securityReport, null, 2)}\n`);
  write('security/security-checklist.md', renderSecurityChecklist(bundle.securityReport));
  write('security/threat-model.md', renderThreatModel(bundle.securityReport));
  write('api-route-catalog.json', `${JSON.stringify(bundle.deploymentManifest.apiRoutes, null, 2)}\n`);
  return written;
}

export function renderDockerCompose(config: AipcRuntimeConfig): string {
  return `services:\n  api:\n    image: node:22-alpine\n    working_dir: /app\n    command: sh -lc "npm ci && npm run build && node dist/apps/cli/src/index.js serve examples/agentic/mcp-tool-governance-v1.aipl --host 0.0.0.0 --port ${config.api.port} --stage production"\n    ports:\n      - "127.0.0.1:${config.api.port}:${config.api.port}"\n    env_file:\n      - .env.docker.example\n    volumes:\n      - ./:/app\n      - aipc-data:/app/data\n      - aipc-artifacts:/app/.artifacts\n    depends_on:\n      db:\n        condition: service_healthy\n    healthcheck:\n      test: ["CMD", "wget", "-qO-", "http://127.0.0.1:${config.api.port}/health"]\n      interval: 15s\n      timeout: 5s\n      retries: 10\n\n  web:\n    image: node:22-alpine\n    working_dir: /app\n    command: sh -lc "npm ci && npm run build && node dist/apps/cli/src/index.js command-center examples/agentic/mcp-tool-governance-v1.aipl --out-dir ./.artifacts/docker-command-center --stage production && node -e \"const http=require('http'),fs=require('fs'); const html=fs.readFileSync('.artifacts/docker-command-center/premium-command-center-preview.html'); http.createServer((req,res)=>{res.setHeader('content-type','text/html');res.end(html)}).listen(${config.web.port},'0.0.0.0')\""\n    ports:\n      - "127.0.0.1:${config.web.port}:${config.web.port}"\n    env_file:\n      - .env.docker.example\n    volumes:\n      - ./:/app\n    depends_on:\n      api:\n        condition: service_healthy\n\n  db:\n    image: postgres:16-alpine\n    environment:\n      POSTGRES_DB: aipc\n      POSTGRES_USER: \${POSTGRES_USER:-aipc}\n      POSTGRES_PASSWORD: \${POSTGRES_PASSWORD:?POSTGRES_PASSWORD is required}\n    ports:\n      - "127.0.0.1:5432:5432"\n    volumes:\n      - aipc-postgres:/var/lib/postgresql/data\n    healthcheck:\n      test: ["CMD-SHELL", "pg_isready -U aipc -d aipc"]\n      interval: 10s\n      timeout: 5s\n      retries: 10\n\nvolumes:\n  aipc-data:\n  aipc-artifacts:\n  aipc-postgres:\n`;
}

export function renderMigrationPlanSql(): string {
  return `-- AIPC enterprise state schema starter.\n-- SQLite remains the default local demo store. Postgres uses the same logical entities.\n\nCREATE TABLE IF NOT EXISTS policies (\n  id TEXT PRIMARY KEY,\n  name TEXT NOT NULL,\n  owner TEXT,\n  domain TEXT,\n  status TEXT NOT NULL DEFAULT 'draft',\n  created_at TEXT NOT NULL,\n  updated_at TEXT NOT NULL\n);\n\nCREATE TABLE IF NOT EXISTS policy_versions (\n  id TEXT PRIMARY KEY,\n  policy_id TEXT NOT NULL REFERENCES policies(id),\n  version TEXT NOT NULL,\n  schema_version TEXT NOT NULL,\n  source_hash TEXT NOT NULL,\n  manifest_hash TEXT NOT NULL,\n  stage TEXT NOT NULL,\n  promotion_metadata_json TEXT NOT NULL,\n  created_at TEXT NOT NULL,\n  UNIQUE(policy_id, version)\n);\n\nCREATE TABLE IF NOT EXISTS compiled_artifacts (\n  id TEXT PRIMARY KEY,\n  policy_version_id TEXT NOT NULL REFERENCES policy_versions(id),\n  artifact_type TEXT NOT NULL,\n  checksum TEXT NOT NULL,\n  storage_uri TEXT NOT NULL,\n  created_at TEXT NOT NULL\n);\n\nCREATE TABLE IF NOT EXISTS decision_traces (\n  id TEXT PRIMARY KEY,\n  policy_version_id TEXT NOT NULL REFERENCES policy_versions(id),\n  request_id TEXT NOT NULL,\n  final_effect TEXT NOT NULL,\n  input_hash TEXT NOT NULL,\n  trace_json TEXT NOT NULL,\n  created_at TEXT NOT NULL\n);\n\nCREATE TABLE IF NOT EXISTS audit_events (\n  id TEXT PRIMARY KEY,\n  event_type TEXT NOT NULL,\n  actor TEXT,\n  request_id TEXT,\n  payload_hash TEXT NOT NULL,\n  payload_redacted_json TEXT NOT NULL,\n  created_at TEXT NOT NULL\n);\n`;
}

function buildConfigProfileFromConfig(config: AipcRuntimeConfig): AipcConfigProfile {
  const profile = buildConfigProfile({});
  return {
    ...profile,
    config,
    findings: [],
    envTemplate: renderEnvTemplate(config),
    dockerEnvTemplate: renderEnvTemplate({ ...config, database: { ...config.database, kind: 'postgres', url: 'postgres://aipc:aipc@db:5432/aipc' } })
  };
}

function renderOperationalRunbook(policyName: string, config: AipcRuntimeConfig): string {
  return `# AIPC Enterprise Deployment Runbook\n\nPolicy used for smoke/demo: **${policyName}**\nEnvironment: **${config.environment}**\n\n## Fresh boot\n\n\`\`\`bash\nnpm ci\nnpm run check\nnpm test\nnpm run demo:all\nnode dist/apps/cli/src/index.js enterprise-deployment examples/agentic/mcp-tool-governance-v1.aipl --out-dir ./.artifacts/enterprise-deployment --stage production\n\`\`\`\n\n## Docker demo\n\n\`\`\`bash\ncp .artifacts/enterprise-deployment/.env.docker.example .env.docker.example\ndocker compose config\ndocker compose up --build\n\`\`\`\n\n## Operational checks\n\n- Confirm \`GET /health\` returns the expected policy name, version and stage.\n- Run \`aipc drift\` before buyer review if any policy file changed.\n- Export Evidence Room and Command Center artifacts after final policy compile.\n- Preserve \`smoke-summary.json\` and final checksums in the buyer room.\n\n## Shutdown\n\n\`\`\`bash\ndocker compose down\n\`\`\`\n`;
}

function renderBackupRestoreRunbook(config: AipcRuntimeConfig): string {
  return `# Backup and Restore Runbook\n\n## What to back up\n\n- Database: ${config.database.kind}\n- Evidence/object storage: ${config.storage.kind}\n- Registry/state directories: \`.registry\`, \`.aipc-state\`, release artifacts\n- Ledger directories and Merkle checkpoints\n\n## Restore check\n\n1. Restore database and object storage.\n2. Run \`npm ci && npm run build\`.\n3. Run \`aipc ledger-v2-verify\` against restored ledger checkpoints.\n4. Run \`aipc drift\` against the active policy and runtime artifact.\n5. Re-export Evidence Room and compare release checksums.\n\n## Caveat\n\nLocal filesystem demos are portable, but production-grade WORM/object-lock guarantees depend on the configured storage provider.\n`;
}
