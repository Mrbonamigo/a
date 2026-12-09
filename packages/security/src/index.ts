import { mkdirSync, writeFileSync } from 'fs';
import { dirname, join } from 'path';
import { AipcRuntimeConfig, validateAipcConfig } from '../../config/src';
import { NormalizedManifest } from '../../aipl-ast/src';
import { PermissionGraph } from '../../graph-engine/src';

export type SecurityControlStatus = 'implemented' | 'documented' | 'requires-operator-config' | 'blocked';
export type SecurityControlSeverity = 'low' | 'medium' | 'high' | 'critical';

export interface SecurityControl {
  id: string;
  title: string;
  category: 'auth' | 'rbac' | 'database' | 'encryption' | 'rate-limit' | 'audit' | 'secrets' | 'privacy' | 'runtime' | 'deployment';
  status: SecurityControlStatus;
  severity: SecurityControlSeverity;
  evidence: string[];
  buyerMeaning: string;
  operatorAction: string;
}

export interface RbacRole {
  role: 'admin' | 'security_reviewer' | 'policy_author' | 'auditor' | 'buyer_viewer' | 'runtime_service';
  description: string;
  allowedActions: string[];
  deniedActions: string[];
}

export interface AuditEventSpec {
  eventType: string;
  actorRequired: boolean;
  requestIdRequired: boolean;
  redactionProfile: 'standard' | 'sensitive' | 'forensic';
  retention: string;
  fields: string[];
}

export interface ThreatModelEntry {
  threat: string;
  likelySurface: string;
  control: string;
  residualRisk: string;
  evidenceArtifact: string;
}

export interface SecurityHardeningReport {
  schemaVersion: 'aipc.security-hardening.v1';
  generatedAt: string;
  policyName?: string;
  environment: string;
  readiness: {
    status: 'demo-ready' | 'production-ready-with-operator-config' | 'blocked';
    blockerCount: number;
    warningCount: number;
    score: number;
  };
  controls: SecurityControl[];
  rbacMatrix: RbacRole[];
  auditEventCatalog: AuditEventSpec[];
  threatModel: ThreatModelEntry[];
  errorTaxonomy: Array<{ code: string; httpStatus: number; message: string; operatorAction: string }>;
  privacyNotes: string[];
  configFindings: ReturnType<typeof validateAipcConfig>;
  disclaimers: string[];
}

export function buildSecurityHardeningReport(input: {
  config: AipcRuntimeConfig;
  manifest?: NormalizedManifest;
  graph?: PermissionGraph;
  generatedAt?: string;
}): SecurityHardeningReport {
  const configFindings = validateAipcConfig(input.config);
  const controls = buildSecurityControls(input.config, input.manifest, input.graph);
  const blockerCount = configFindings.filter((item) => item.severity === 'blocker').length + controls.filter((item) => item.status === 'blocked').length;
  const warningCount = configFindings.filter((item) => item.severity === 'warning').length + controls.filter((item) => item.status === 'requires-operator-config').length;
  const implementedCount = controls.filter((item) => item.status === 'implemented' || item.status === 'documented').length;
  const score = Math.max(0, Math.round((implementedCount / Math.max(controls.length, 1)) * 100) - blockerCount * 20 - warningCount * 3);

  return {
    schemaVersion: 'aipc.security-hardening.v1',
    generatedAt: input.generatedAt ?? new Date().toISOString(),
    policyName: input.manifest?.policyName,
    environment: input.config.environment,
    readiness: {
      status: blockerCount > 0 ? 'blocked' : input.config.environment === 'production' ? 'production-ready-with-operator-config' : 'demo-ready',
      blockerCount,
      warningCount,
      score
    },
    controls,
    rbacMatrix: buildRbacMatrix(),
    auditEventCatalog: buildAuditEventCatalog(input.config),
    threatModel: buildThreatModel(input.manifest, input.graph),
    errorTaxonomy: buildErrorTaxonomy(),
    privacyNotes: buildPrivacyNotes(input.config),
    configFindings,
    disclaimers: [
      'Security hardening artifacts describe product and deployment controls; they are not a penetration test report.',
      'Compliance mappings remain technical governance evidence, not legal advice or regulatory certification.',
      'External identity, KMS, object lock and network policy should be bound to the buyer environment during diligence or pilot integration.'
    ]
  };
}

export function writeSecurityHardeningArtifacts(report: SecurityHardeningReport, outDir: string): string[] {
  mkdirSync(outDir, { recursive: true });
  const written: string[] = [];
  const write = (fileName: string, body: string): void => {
    const path = join(outDir, fileName);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, body, 'utf8');
    written.push(path);
  };

  write('security-hardening-report.json', `${JSON.stringify(report, null, 2)}\n`);
  write('security-checklist.md', renderSecurityChecklist(report));
  write('threat-model.md', renderThreatModel(report));
  write('rbac-matrix.json', `${JSON.stringify(report.rbacMatrix, null, 2)}\n`);
  write('audit-event-catalog.json', `${JSON.stringify(report.auditEventCatalog, null, 2)}\n`);
  write('error-taxonomy.json', `${JSON.stringify(report.errorTaxonomy, null, 2)}\n`);
  write('privacy-notes.md', renderPrivacyNotes(report));
  write('secrets-handling.md', renderSecretsHandling(report));
  return written;
}

export function renderSecurityChecklist(report: SecurityHardeningReport): string {
  const controls = report.controls.map((control) => `- [${control.status === 'implemented' || control.status === 'documented' ? 'x' : ' '}] **${control.id}** — ${control.title}\n  - Status: ${control.status}\n  - Evidence: ${control.evidence.join(', ')}\n  - Operator action: ${control.operatorAction}`).join('\n');
  return `# AIPC Security Hardening Checklist\n\nReadiness: **${report.readiness.status}** (${report.readiness.score}/100)\n\n${controls}\n\n## Disclaimers\n${report.disclaimers.map((item) => `- ${item}`).join('\n')}\n`;
}

export function renderThreatModel(report: SecurityHardeningReport): string {
  const rows = report.threatModel.map((entry) => `| ${entry.threat} | ${entry.likelySurface} | ${entry.control} | ${entry.residualRisk} | ${entry.evidenceArtifact} |`).join('\n');
  return `# AIPC Threat Model\n\n| Threat | Surface | Control | Residual risk | Evidence |\n|---|---|---|---|---|\n${rows}\n`;
}

export function renderPrivacyNotes(report: SecurityHardeningReport): string {
  return `# AIPC Privacy Notes\n\n${report.privacyNotes.map((item) => `- ${item}`).join('\n')}\n\n## Redaction posture\nAudit level: ${report.auditEventCatalog[0]?.redactionProfile ?? 'standard'}\n`;
}

export function renderSecretsHandling(report: SecurityHardeningReport): string {
  const secrets = report.configFindings.filter((item) => item.field.includes('SECRET') || item.field.includes('KEY'));
  return `# Secrets Handling\n\nAIPC separates generated artifacts from runtime secrets. Release ZIPs should include templates and checksums, never real secrets.\n\n## Current secret findings\n${secrets.length === 0 ? '- No secret blockers in the evaluated config.' : secrets.map((item) => `- ${item.severity}: ${item.field} — ${item.message}`).join('\n')}\n\n## Operator rules\n- Keep AIPC_ENCRYPTION_KEY and AIPC_JWT_SECRET outside source control.\n- Rotate secrets before any external buyer demo.\n- Prefer KMS-backed key material for production.\n- Never include raw prompts, access tokens or provider credentials in buyer packets.\n`;
}

function buildSecurityControls(config: AipcRuntimeConfig, manifest?: NormalizedManifest, graph?: PermissionGraph): SecurityControl[] {
  return [
    {
      id: 'SEC-AUTH-001',
      title: 'Enterprise demo authentication mode is explicit',
      category: 'auth',
      status: config.environment === 'production' && config.security.authMode === 'dev-header' ? 'blocked' : 'implemented',
      severity: 'critical',
      evidence: ['packages/config', 'apps/api/src/security/auth-contract.ts', '.env.example'],
      buyerMeaning: 'Reviewers can see whether demo access is header-based, signed-session, or external OIDC.',
      operatorAction: 'Use signed-session for controlled demo rooms; bind external-oidc during buyer integration.'
    },
    {
      id: 'SEC-RBAC-001',
      title: 'RBAC matrix covers author, reviewer, auditor, buyer and runtime service roles',
      category: 'rbac',
      status: 'implemented',
      severity: 'high',
      evidence: ['rbac-matrix.json', 'apps/api/src/security/rbac-contract.ts'],
      buyerMeaning: 'Buyer mode is separated from policy mutation and runtime service operations.',
      operatorAction: 'Map buyer identity groups to buyer_viewer and security reviewers to security_reviewer.'
    },
    {
      id: 'SEC-DB-001',
      title: 'SQLite default with Postgres optional migration contract',
      category: 'database',
      status: 'documented',
      severity: 'medium',
      evidence: ['docs/deployment.md', 'apps/api/src/db/migration-plan.sql', 'docker-compose.yml'],
      buyerMeaning: 'Demo can boot locally while enterprise buyers can move to Postgres without changing policy artifacts.',
      operatorAction: 'Use SQLite for offline buyer demo; set DATABASE_URL for Postgres in shared diligence environments.'
    },
    {
      id: 'SEC-ENC-001',
      title: 'Encryption-at-rest strategy and key status are visible',
      category: 'encryption',
      status: config.security.encryptionKeyStatus === 'provided' ? 'implemented' : 'requires-operator-config',
      severity: 'critical',
      evidence: ['docs/security/encryption-at-rest.md', 'security-hardening-report.json'],
      buyerMeaning: 'AIPC distinguishes product capability from operator key provisioning.',
      operatorAction: 'Provide key material via environment or KMS before production-like deployment.'
    },
    {
      id: 'SEC-RATE-001',
      title: 'Rate limit defaults protect PDP and evidence export surfaces',
      category: 'rate-limit',
      status: config.security.rateLimitMaxRequests <= 1000 ? 'implemented' : 'requires-operator-config',
      severity: 'medium',
      evidence: ['packages/config', 'apps/api/src/security/rate-limit-contract.ts'],
      buyerMeaning: 'Runtime decision surfaces have explicit abuse-control defaults.',
      operatorAction: 'Tune per buyer demo size, but keep production PDP limits conservative.'
    },
    {
      id: 'SEC-AUDIT-001',
      title: 'Sensitive actions emit request IDs and audit event contracts',
      category: 'audit',
      status: 'implemented',
      severity: 'high',
      evidence: ['audit-event-catalog.json', 'packages/accountability-ledger', 'packages/ledger-v2'],
      buyerMeaning: 'Plan/apply/rollback, MCP calls, approvals and evidence exports have traceable event shapes.',
      operatorAction: 'Forward audit logs to SIEM during enterprise integration.'
    },
    {
      id: 'SEC-PRIV-001',
      title: 'Persona-based redaction profile protects buyer packets',
      category: 'privacy',
      status: 'implemented',
      severity: 'high',
      evidence: ['packages/evidence-room', 'packages/ledger-v2', 'privacy-notes.md'],
      buyerMeaning: 'Evidence can be shared without exposing raw prompts or sensitive runtime payloads by default.',
      operatorAction: 'Review redaction profile before sending any packet outside the company.'
    },
    {
      id: 'SEC-RUNTIME-001',
      title: 'Production runtime fail mode is deny-first',
      category: 'runtime',
      status: config.security.failMode === 'closed' ? 'implemented' : 'requires-operator-config',
      severity: 'critical',
      evidence: ['packages/pdp', 'packages/runtime-js', 'packages/mcp-gateway'],
      buyerMeaning: 'Dangerous tool calls and policy lookup failures do not silently become allowed actions.',
      operatorAction: 'Keep AIPC_FAIL_MODE=closed outside local development.'
    },
    {
      id: 'SEC-GRAPH-001',
      title: 'Permission graph risk paths are included in security review',
      category: 'deployment',
      status: graph && graph.summary.riskPathCount >= 0 ? 'implemented' : 'documented',
      severity: 'medium',
      evidence: ['graph-risk-paths.json', 'blast-radius-report.json'],
      buyerMeaning: `Review can include ${graph?.summary.riskPathCount ?? 0} discovered risk paths for ${manifest?.policyName ?? 'the policy'}.`,
      operatorAction: 'Export graph-risk-review.md before technical diligence.'
    }
  ];
}

function buildRbacMatrix(): RbacRole[] {
  return [
    { role: 'admin', description: 'Controls users, deployment config, policy packs and emergency suspension.', allowedActions: ['*'], deniedActions: [] },
    { role: 'security_reviewer', description: 'Reviews plans, blast radius, attack simulations, drift and runtime decisions.', allowedActions: ['policy:read', 'plan:approve', 'drift:read', 'attack:run', 'evidence:export:ciso', 'suspend:create'], deniedActions: ['user:admin', 'config:secret:read'] },
    { role: 'policy_author', description: 'Creates and tests AIPL policies before promotion.', allowedActions: ['policy:create', 'policy:update', 'compile:run', 'test:run', 'plan:create'], deniedActions: ['plan:apply:production', 'evidence:export:buyer'] },
    { role: 'auditor', description: 'Reads immutable evidence, compliance matrices and ledger verification reports.', allowedActions: ['policy:read', 'ledger:read', 'evidence:export:auditor', 'compliance:read'], deniedActions: ['policy:update', 'plan:apply'] },
    { role: 'buyer_viewer', description: 'Sees buyer-safe command center and diligence packets only.', allowedActions: ['command-center:read:buyer', 'evidence:export:buyer', 'docs:read'], deniedActions: ['runtime:secret:read', 'raw-trace:read', 'policy:update', 'plan:apply'] },
    { role: 'runtime_service', description: 'Machine role for PDP, MCP gateway and integration adapters.', allowedActions: ['decision:create', 'trace:create', 'ledger:event:create'], deniedActions: ['evidence:export:buyer', 'user:admin'] }
  ];
}

function buildAuditEventCatalog(config: AipcRuntimeConfig): AuditEventSpec[] {
  const profile = config.security.auditLogLevel === 'forensic' ? 'forensic' : config.security.auditLogLevel === 'sensitive' ? 'sensitive' : 'standard';
  return [
    { eventType: 'policy_compiled', actorRequired: true, requestIdRequired: true, redactionProfile: profile, retention: '365 days minimum', fields: ['policyName', 'version', 'sourceHash', 'diagnosticsSummary'] },
    { eventType: 'plan_created', actorRequired: true, requestIdRequired: true, redactionProfile: profile, retention: '7 years recommended for production', fields: ['planHash', 'riskDelta', 'complianceDelta', 'approvalRequirements'] },
    { eventType: 'plan_applied', actorRequired: true, requestIdRequired: true, redactionProfile: profile, retention: '7 years recommended for production', fields: ['planHash', 'approvedBy', 'changeReason', 'stateVersion'] },
    { eventType: 'runtime_decision', actorRequired: false, requestIdRequired: true, redactionProfile: 'sensitive', retention: 'policy evidence retention', fields: ['decisionId', 'policyHash', 'finalEffect', 'approvalSummary', 'inputHash'] },
    { eventType: 'mcp_tool_call_governed', actorRequired: false, requestIdRequired: true, redactionProfile: 'sensitive', retention: 'policy evidence retention', fields: ['serverId', 'toolName', 'riskClass', 'decision', 'ledgerEventId'] },
    { eventType: 'evidence_bundle_exported', actorRequired: true, requestIdRequired: true, redactionProfile: profile, retention: 'buyer-room retention policy', fields: ['bundleId', 'profile', 'checksum', 'missingEvidence'] },
    { eventType: 'security_exception', actorRequired: true, requestIdRequired: true, redactionProfile: 'forensic', retention: 'legal hold aware', fields: ['exceptionId', 'scope', 'expiresAt', 'acceptedBy', 'riskOwner'] }
  ];
}

function buildThreatModel(manifest?: NormalizedManifest, graph?: PermissionGraph): ThreatModelEntry[] {
  const policyLabel = manifest ? `${manifest.policyName}@${manifest.version}` : 'compiled policy';
  const graphLabel = graph ? `${graph.summary.agentCount} agents / ${graph.summary.toolCount} tools` : 'permission graph';
  return [
    { threat: 'Prompt injection triggers dangerous tool call', likelySurface: 'MCP gateway / runtime PDP', control: 'Tool risk classifier, approval middleware, deny-by-default fail mode', residualRisk: 'Unknown model behavior can still request unsafe actions; policy blocks execution when integrated.', evidenceArtifact: 'mcp-governance-report.json' },
    { threat: 'Buyer packet leaks raw sensitive trace data', likelySurface: 'Evidence Room export', control: 'Buyer privacy view and redaction profile', residualRisk: 'Operator must review packet before external sharing.', evidenceArtifact: 'buyer-summary-packet.md' },
    { threat: 'Policy changed outside approved state flow', likelySurface: 'Registry/state backend', control: 'Plan hash, apply lock, drift report and ledger event', residualRisk: 'Remote PDP integrations must report loaded artifact hash.', evidenceArtifact: 'drift-report.json' },
    { threat: 'Unauthorized production apply', likelySurface: 'CLI/API apply endpoint', control: 'RBAC role separation and production approval metadata', residualRisk: 'External identity binding is operator-managed.', evidenceArtifact: 'rbac-matrix.json' },
    { threat: 'Tampered audit/evidence chain', likelySurface: 'Accountability ledger storage', control: 'Hash chain, signed events, Merkle checkpoints and WORM storage path', residualRisk: 'Local demo storage is not equivalent to independent notarization.', evidenceArtifact: 'merkle-checkpoint.json' },
    { threat: `Policy-specific tool/data blast radius for ${policyLabel}`, likelySurface: graphLabel, control: 'Agent Permission Graph and Blast Radius simulation', residualRisk: 'Scoring is explainable but scenario-bound, not a full adversarial proof.', evidenceArtifact: 'blast-radius-report.md' }
  ];
}

function buildErrorTaxonomy(): Array<{ code: string; httpStatus: number; message: string; operatorAction: string }> {
  return [
    { code: 'AIPC_AUTH_REQUIRED', httpStatus: 401, message: 'Authentication is required for this action.', operatorAction: 'Check session, OIDC mapping or dev header in local mode.' },
    { code: 'AIPC_FORBIDDEN_ROLE', httpStatus: 403, message: 'Current role is not permitted to perform this action.', operatorAction: 'Review RBAC matrix and assign least-privilege role.' },
    { code: 'AIPC_POLICY_BLOCKED', httpStatus: 409, message: 'Policy has blocker diagnostics or unsafe plan changes.', operatorAction: 'Run compile, plan and test harness before retrying.' },
    { code: 'AIPC_APPROVAL_REQUIRED', httpStatus: 428, message: 'Human approval evidence is required before execution.', operatorAction: 'Collect approval workflow evidence and retry with approver metadata.' },
    { code: 'AIPC_RATE_LIMITED', httpStatus: 429, message: 'Rate limit exceeded.', operatorAction: 'Throttle client or tune rate limit for controlled load test.' },
    { code: 'AIPC_RUNTIME_FAIL_CLOSED', httpStatus: 503, message: 'Runtime policy decision unavailable and fail-closed is active.', operatorAction: 'Restore PDP/registry access or explicitly suspend affected agent/tool.' }
  ];
}

function buildPrivacyNotes(config: AipcRuntimeConfig): string[] {
  return [
    `Configured redact fields: ${config.observability.redactFields.join(', ')}.`,
    'Buyer packets should default to buyer privacy view and exclude raw prompts, raw input payloads and credentials.',
    'Ledger proofs preserve integrity hashes while privacy views can redact sensitive fields for counsel, buyer and regulator audiences.',
    'Retention and legal hold metadata are product controls; operator legal counsel should set actual retention periods per jurisdiction.',
    'MCP tool schemas and descriptions are treated as untrusted unless server trust is explicitly configured.'
  ];
}
export * from './approvals';
export * from './redaction';
export * from './fail-mode';
export * from './encryption';
export * from './oidc-adapter';
export * from './session';
export * from './secret-scan';
export * from './sbom';
export * from './security-report';
