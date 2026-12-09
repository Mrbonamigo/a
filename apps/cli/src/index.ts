#!/usr/bin/env node
import { timingSafeEqual } from 'crypto';
import { createServer } from 'http';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'fs';
import { basename, dirname, join, resolve } from 'path';
import { PromotionStage } from '../../../packages/aipl-ast/src';
import { compilePolicySource } from '../../../packages/compiler/src';
import { diffPermissionGraphs, renderGraphDot, renderGraphMermaid, renderGraphRiskReviewMarkdown } from '../../../packages/graph-engine/src';
import { buildBlastRadiusReport, renderBlastRadiusMarkdown, type BlastRadiusScenario } from '../../../packages/blast-radius/src';
import { buildComplianceReport, diffComplianceReports } from '../../../packages/compliance-mapper/src';
import { buildComplianceMatrixExport, buildEvidenceCompleteness, getFrameworkPackCatalog, renderComplianceLibraryMarkdown } from '../../../packages/compliance-library/src';
import { parsePolicyTestSuite, renderPolicyTestMarkdown, runPolicyTestSuite } from '../../../packages/test-harness/src';
import { buildDiligenceReport, renderDiligenceMarkdown } from '../../../packages/diligence-reporter/src';
import { appendGovernanceEvent, buildGovernanceReport, grantWaiver, readGovernanceEvents, updatePromotionMetadata } from '../../../packages/governance-core/src';
import {
  closeIncident,
  openIncident,
  readLedgerEvents,
  recordDecisionToLedger,
  verifyLedger,
  writeIncidentReconstruction,
  writeProofBundle,
  type AccountabilityRiskClass
} from '../../../packages/accountability-ledger/src';
import {
  createPolicyEngine,
  loadPolicyArtifactFromRegistry,
  type RegistrySelector
} from '../../../packages/integration-sdk/src';
import { PromotionMetadata, registerCompiledPolicy, readIndex } from '../../../packages/registry/src';
import { evaluateManifestDetailed, RuntimeInput } from '../../../packages/runtime-js/src';
import { diffManifests } from '../../../packages/semantic-diff/src';
import { migratePolicySourceToV1 } from '../../../packages/aipl-migrator/src';
import { buildPlan, buildPlanFromArtifacts, writePlanArtifacts, verifyPlanHash, PlanArtifact } from '../../../packages/plan-engine/src';
import { applyPlan, buildDriftReport, getCurrentSnapshot, listDeploymentVersions, rollbackState, stateVersionToSnapshot, suspendTarget } from '../../../packages/state-backend/src';
import { createPdpRuntime, buildPdpRuntimeSummary, type PdpBatchRequestEnvelope, type PdpRequestEnvelope } from '../../../packages/pdp/src';
import { buildWebhookAdapterContract } from '../../../packages/webhook-adapter/src';
import { buildOpaBundle } from '../../../packages/opa-bundle/src';
import { buildKubernetesAdmissionBundle } from '../../../packages/k8s-admission/src';
import { buildOtelAdapterContract, buildOtelTraceEnvelope } from '../../../packages/otel-adapter/src';
import { buildMcpGatewayReport, buildMcpToolCatalog, evaluateMcpToolCall, type McpGatewayTrustConfig, type McpToolCallRequest } from '../../../packages/mcp-gateway/src';
import { buildAttackSimulationReport, buildDefaultAttackScenarios, parseAttackScenarioFile, renderAttackSimulationMarkdown, type AttackProfileName } from '../../../packages/attack-sim/src';
import { buildLedgerV2Verification, readMerkleCheckpoint, writeLedgerV2Export } from '../../../packages/ledger-v2/src';
import { buildEvidenceRoomBundle, writeEvidenceRoomArtifacts } from '../../../packages/evidence-room/src';
import { buildCommandCenterModel, writeCommandCenterArtifacts } from '../../../packages/ui-command-center/src';
import { buildCommandCenterWebAppBundle, renderCommandCenterWebAppHtml, renderCommandCenterWebAppMarkdown } from '../../web/src/app/web-app';
import { buildGuidedOnboardingModel, writeDemoScenarioArtifacts, writeGuidedOnboardingArtifacts } from '../../../packages/guided-onboarding/src';
import { buildLocalPolicyPack, buildPolicyPackManifest, getStarterPackCatalog, installStarterPolicyPack, publishPolicyPackLocal, removePolicyPack, verifyPolicyPack, writePackRegistryIndex } from '../../../packages/policy-packs/src';
import { buildConfigProfile } from '../../../packages/config/src';
import { buildSecurityHardeningReport, writeSecurityHardeningArtifacts } from '../../../packages/security/src';
import { buildEnterpriseDeploymentBundle, writeEnterpriseDeploymentArtifacts } from '../../../packages/enterprise-deployment/src';
import { buildFinalGateBundle, materializeBuyerRoomDocs, writeFinalGateArtifacts } from '../../../packages/final-gate/src';
import { buildCompilerTargetRegistry, exportAllCompilerTargets, exportCompilerTarget, writeCompilerTargetArtifacts, type CompilerTargetId } from '../../../packages/compiler-targets/src';
import { formatAiplSource, lintAiplSource, renderAiplLintMarkdown, buildAiplLanguageEcosystemReport } from '../../../packages/aipl-language-service/src';


interface CliOptions {
  outDir?: string;
  registryDir?: string;
  input?: string;
  traceOut?: string;
  stage?: PromotionStage;
  approvedBy?: string[];
  approvedAt?: string;
  changeReason?: string;
  host?: string;
  port?: number;
  compareTo?: string;
  policyName?: string;
  version?: string;
  config?: string;
  ledgerDir?: string;
  systemId?: string;
  modelId?: string;
  modelVersion?: string;
  promptPolicyPackVersion?: string;
  actor?: string;
  humanResponsible?: string;
  systemOwner?: string;
  systemDepartment?: string;
  riskClass?: AccountabilityRiskClass;
  incidentId?: string;
  decisionId?: string;
  reason?: string;
  remediation?: string;
  acceptedBy?: string;
  redactionPaths?: string[];
  fromVersion?: string;
  toVersion?: string;
  proposedBy?: string;
  promotedBy?: string;
  promotionTicket?: string;
  grantedBy?: string;
  scope?: string;
  expiresAt?: string;
  toStage?: PromotionStage;
  emit?: string[];
  format?: string[];
  scenario?: string;
  stateDir?: string;
  runtime?: string;
  target?: string;
  trustConfig?: string;
  tool?: string;
  tests?: string;
  coverage?: boolean;
  regression?: boolean;
  profile?: string;
  checkpoint?: string;
  profiles?: string[];
  keyId?: string;
  signingKey?: string;
  retentionDays?: number;
  legalHold?: boolean;
  packsDir?: string;
  packDir?: string;
  marketplaceDir?: string;
  materialize?: boolean;
}




export interface ServerState {
  engine: ReturnType<typeof createPolicyEngine>;
  selector?: RegistrySelector;
  registryDir?: string;
}

export interface ServeServerOptions {
  apiKey?: string;
  adminKey?: string;
  approvalSecret?: string;
  readTimeoutMs?: number;
}

function printUsage(): void {
  console.log(`AIPC — AI Policy Compiler

Usage:
  aipc validate <file>
  aipc aipl-lint <file> [--out-dir <dir>]
  aipc aipl-format <file> [--out-dir <dir>]
  aipc language-report [--out-dir <dir>]
  aipc export <file> --target <target|all> --out-dir <dir> [--stage <draft|staging|production>]
  aipc targets
  aipc inspect <file>
  aipc migrate <file> --from v0 --to v1 [--out-dir <dir>]
  aipc compile <file> --out-dir <dir> [--stage <draft|staging|production>] [--emit manifest,graph,runtime,rego,ui,compliance,schema,risk,blast]
  aipc graph <file> [--out-dir <dir>] [--format json,dot,mermaid] [--compare-to <file>]
  aipc blast-radius <file> [--scenario <json-file>] [--out-dir <dir>]
  aipc runtime-fabric <file> --out-dir <dir> [--stage <draft|staging|production>]
  aipc batch-decide <file> --input <json-file> [--stage <draft|staging|production>] [--out-dir <dir>]
  aipc mcp-govern <file> --input <json-file> [--trust-config <json-file>] [--out-dir <dir>] [--stage <draft|staging|production>]
  aipc compliance-library <file> [--out-dir <dir>] [--stage <draft|staging|production>]
  aipc test <file> --tests <json-file> [--out-dir <dir>] [--coverage] [--regression] [--stage <draft|staging|production>]
  aipc attack-sim <file> [--profile <owasp-agentic|buyer-demo|strict-runtime>] [--input <scenario-json>] [--out-dir <dir>]
  aipc ledger-v2-export --ledger-dir <dir> --out-dir <dir> [--scope <scope>] [--key-id <id>] [--retention-days <days>] [--legal-hold]
  aipc ledger-v2-verify --ledger-dir <dir> [--checkpoint <merkle-checkpoint-json>]
  aipc evidence-room <file> --out-dir <dir> [--input <json-file>] [--tests <json-file>] [--ledger-dir <dir>] [--stage <draft|staging|production>]
  aipc command-center <file> --out-dir <dir> [--input <json-file>] [--tests <json-file>] [--ledger-dir <dir>] [--stage <draft|staging|production>]
  aipc onboarding <file> --out-dir <dir> [--stage <draft|staging|production>]
  aipc demo-scenarios <file> --out-dir <dir> [--stage <draft|staging|production>]
  aipc pack list [--packs-dir <dir>]
  aipc pack install <pack-name> [--packs-dir <dir>]
  aipc pack remove <pack-name> [--packs-dir <dir>]
  aipc pack verify <pack-dir>
  aipc pack build <pack-dir>
  aipc pack publish-local <pack-dir> [--marketplace-dir <dir>]
  aipc config-profile [--out-dir <dir>]
  aipc security-hardening <file> --out-dir <dir> [--stage <draft|staging|production>]
  aipc enterprise-deployment <file> --out-dir <dir> [--stage <draft|staging|production>]
  aipc final-gate <file> --out-dir <dir> [--stage <draft|staging|production>] [--materialize]
  aipc plan <file> --state <dir> --out-dir <dir> [--stage <draft|staging|production>]
  aipc apply <plan-json> --state <dir> [--approved-by <csv>] [--change-reason <text>] [--actor <actor>]
  aipc rollback --state <dir> --policy-name <name> [--to-version <version>] --change-reason <text> [--approved-by <csv>] [--out-dir <dir>]
  aipc drift <file> --state <dir> [--runtime <json-file>] [--out-dir <dir>]
  aipc suspend --state <dir> --policy-name <name> [--target <policy|agent:name|tool:name>] --reason <text> [--actor <actor>]
  aipc compliance <file>
  aipc compliance-diff <left-file> <right-file>
  aipc diligence <file> --input <json-file> --out-dir <dir> [--compare-to <file>] [--stage <draft|staging|production>] [--approved-by <csv>] [--approved-at <iso>] [--change-reason <text>]
  aipc diff <left-file> <right-file>
  aipc decide <file> --input <json-file> [--trace-out <json-file>] [--stage <draft|staging|production>]
  aipc evidence <file> --input <json-file> --out-dir <dir> [--stage <draft|staging|production>] [--approved-by <csv>] [--approved-at <iso>] [--change-reason <text>]
  aipc ledger-record <file> --input <json-file> --ledger-dir <dir> --system-id <id> [--stage <draft|staging|production>] [--model-id <id>] [--model-version <version>] [--actor <actor>] [--human-responsible <actor>] [--system-owner <owner>] [--system-department <dept>] [--risk-class <low|medium|high|critical>] [--redact-paths <csv>]
  aipc ledger-verify --ledger-dir <dir>
  aipc ledger-events --ledger-dir <dir>
  aipc ledger-proof --ledger-dir <dir> --out-dir <dir> [--decision-id <id>] [--incident-id <id>] [--system-id <id>]
  aipc incident-open --ledger-dir <dir> --decision-id <id> --system-id <id> --reason <text> [--incident-id <id>] [--actor <actor>] [--human-responsible <actor>] [--system-owner <owner>]
  aipc incident-close --ledger-dir <dir> --incident-id <id> --system-id <id> --reason <text> [--remediation <text>] [--accepted-by <actor>]
  aipc incident-reconstruct --ledger-dir <dir> --incident-id <id> --out-dir <dir>
  aipc register <file> --registry-dir <dir> [--stage <draft|staging|production>] [--approved-by <csv>] [--approved-at <iso>] [--change-reason <text>]
  aipc registry-index --registry-dir <dir>
  aipc registry-inspect --registry-dir <dir> --policy-name <name> [--version <version>] [--stage <draft|staging|production>]
  aipc governance-report --registry-dir <dir> --policy-name <name>
  aipc governance-log --registry-dir <dir> [--policy-name <name>]
  aipc promote --registry-dir <dir> --policy-name <name> --version <version> --to-stage <draft|staging|production> [--proposed-by <actor>] [--approved-by <csv>] [--promoted-by <actor>] [--approved-at <iso>] [--change-reason <text>] [--promotion-ticket <id>]
  aipc grant-waiver --registry-dir <dir> --policy-name <name> --version <version> --granted-by <actor> --scope <scope> --change-reason <text> [--expires-at <iso>]
  aipc serve <file> [--host <host>] [--port <port>] [--stage <draft|staging|production>]
  aipc serve-registry --registry-dir <dir> --policy-name <name> [--version <version>] [--stage <draft|staging|production>] [--host <host>] [--port <port>]
`);
}

function parseOptions(args: string[]): CliOptions {
  const options: CliOptions = {};

  for (let index = 0; index < args.length; index += 1) {
    const token = args[index];
    if (token === '--out-dir') {
      options.outDir = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--registry-dir') {
      options.registryDir = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--input') {
      options.input = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--trace-out') {
      options.traceOut = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--stage') {
      options.stage = args[index + 1] as PromotionStage;
      index += 1;
      continue;
    }
    if (token === '--approved-by') {
      options.approvedBy = args[index + 1].split(',').map((item) => item.trim()).filter(Boolean);
      index += 1;
      continue;
    }
    if (token === '--approved-at') {
      options.approvedAt = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--change-reason') {
      options.changeReason = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--host') {
      options.host = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--port') {
      options.port = Number(args[index + 1]);
      index += 1;
      continue;
    }
    if (token === '--compare-to') {
      options.compareTo = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--proposed-by') {
      options.proposedBy = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--promoted-by') {
      options.promotedBy = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--promotion-ticket') {
      options.promotionTicket = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--granted-by') {
      options.grantedBy = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--scope') {
      options.scope = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--expires-at') {
      options.expiresAt = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--to-stage') {
      options.toStage = args[index + 1] as PromotionStage;
      index += 1;
      continue;
    }
    if (token === '--policy-name') {
      options.policyName = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--version') {
      options.version = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--config') {
      options.config = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--ledger-dir') {
      options.ledgerDir = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--system-id') {
      options.systemId = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--model-id') {
      options.modelId = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--model-version') {
      options.modelVersion = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--prompt-policy-pack-version') {
      options.promptPolicyPackVersion = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--actor') {
      options.actor = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--human-responsible') {
      options.humanResponsible = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--system-owner') {
      options.systemOwner = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--system-department') {
      options.systemDepartment = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--risk-class') {
      options.riskClass = args[index + 1] as AccountabilityRiskClass;
      index += 1;
      continue;
    }
    if (token === '--incident-id') {
      options.incidentId = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--decision-id') {
      options.decisionId = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--reason') {
      options.reason = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--remediation') {
      options.remediation = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--accepted-by') {
      options.acceptedBy = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--redact-paths') {
      options.redactionPaths = args[index + 1].split(',').map((item) => item.trim()).filter(Boolean);
      index += 1;
      continue;
    }
    if (token === '--from') {
      options.fromVersion = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--to' || token === '--to-version') {
      options.toVersion = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--emit') {
      options.emit = args[index + 1].split(',').map((item) => item.trim()).filter(Boolean);
      index += 1;
      continue;
    }
    if (token === '--format') {
      options.format = args[index + 1].split(',').map((item) => item.trim()).filter(Boolean);
      index += 1;
      continue;
    }
    if (token === '--scenario') {
      options.scenario = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--state') {
      options.stateDir = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--runtime') {
      options.runtime = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--target') {
      options.target = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--trust-config') {
      options.trustConfig = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--tests') {
      options.tests = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--coverage') {
      options.coverage = true;
      continue;
    }
    if (token === '--regression') {
      options.regression = true;
      continue;
    }
    if (token === '--tool') {
      options.tool = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--profile') {
      options.profile = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--checkpoint') {
      options.checkpoint = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--profiles') {
      options.profiles = args[index + 1].split(',').map((item) => item.trim()).filter(Boolean);
      index += 1;
      continue;
    }
    if (token === '--key-id') {
      options.keyId = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--signing-key') {
      options.signingKey = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--retention-days') {
      options.retentionDays = Number(args[index + 1]);
      index += 1;
      continue;
    }
    if (token === '--legal-hold') {
      options.legalHold = true;
      continue;
    }
    if (token === '--packs-dir') {
      options.packsDir = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--pack-dir') {
      options.packDir = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--marketplace-dir') {
      options.marketplaceDir = args[index + 1];
      index += 1;
      continue;
    }
    if (token === '--materialize') {
      options.materialize = true;
      continue;
    }
  }

  return options;
}

function ensureFile(filePath?: string): string {
  if (!filePath) {
    printUsage();
    process.exitCode = 1;
    throw new Error('Missing file path.');
  }
  return resolve(process.cwd(), filePath);
}

function ensureOutDir(outDir?: string): string {
  if (!outDir) {
    printUsage();
    process.exitCode = 1;
    throw new Error('Missing --out-dir value.');
  }
  return resolve(process.cwd(), outDir);
}

function ensureRegistryDir(registryDir?: string): string {
  if (!registryDir) {
    printUsage();
    process.exitCode = 1;
    throw new Error('Missing --registry-dir value.');
  }
  return resolve(process.cwd(), registryDir);
}

function ensureStateDir(stateDir?: string): string {
  if (!stateDir) {
    printUsage();
    process.exitCode = 1;
    throw new Error('Missing --state value.');
  }
  return resolve(process.cwd(), stateDir);
}

function ensureLedgerDir(ledgerDir?: string): string {
  if (!ledgerDir) {
    printUsage();
    process.exitCode = 1;
    throw new Error('Missing --ledger-dir value.');
  }
  return resolve(process.cwd(), ledgerDir);
}

function ensureSystemId(systemId?: string): string {
  if (!systemId) {
    printUsage();
    process.exitCode = 1;
    throw new Error('Missing --system-id value.');
  }
  return systemId;
}

function ensureInput(input?: string): string {
  if (!input) {
    printUsage();
    process.exitCode = 1;
    throw new Error('Missing --input value.');
  }
  return resolve(process.cwd(), input);
}

function ensurePolicyName(policyName?: string): string {
  if (!policyName) {
    printUsage();
    process.exitCode = 1;
    throw new Error('Missing --policy-name value.');
  }
  return policyName;
}

function printDiagnostics(summary: string, diagnostics: Array<{ severity: string; code: string; message: string; location?: { line: number; column: number } }>): void {
  console.error(summary);
  for (const diagnostic of diagnostics) {
    console.error(`- [${diagnostic.severity}] ${diagnostic.code}: ${diagnostic.message}${diagnostic.location ? ` @ ${diagnostic.location.line}:${diagnostic.location.column}` : ''}`);
  }
}

function toPromotionMetadata(options: CliOptions): PromotionMetadata {
  return {
    stage: options.stage,
    approvedBy: options.approvedBy,
    approvedAt: options.approvedAt,
    changeReason: options.changeReason,
    proposedBy: options.proposedBy,
    promotedBy: options.promotedBy,
    promotionTicket: options.promotionTicket
  };
}

function parseRuntimeInput(inputPath: string): RuntimeInput {
  return JSON.parse(readFileSync(inputPath, 'utf8')) as RuntimeInput;
}

function sendJson(res: any, statusCode: number, payload: unknown, extraHeaders: Record<string, string> = {}): void {
  res.statusCode = statusCode;
  res.setHeader('content-type', 'application/json; charset=utf-8');
  for (const [key, value] of Object.entries(extraHeaders)) {
    res.setHeader(key, value);
  }
  res.end(`${JSON.stringify(payload, null, 2)}\n`);
}

function main(): void {
  const [, , command, fileArg, secondArg, ...rest] = process.argv;

  if (!command || command === '--help' || command === '-h') {
    printUsage();
    return;
  }



  if (command === 'targets') {
    console.log(JSON.stringify(buildCompilerTargetRegistry(), null, 2));
    return;
  }

  if (command === 'language-report') {
    const options = parseOptions([fileArg, secondArg, ...rest].filter(Boolean) as string[]);
    const report = buildAiplLanguageEcosystemReport();
    if (options.outDir) {
      const outDir = resolve(process.cwd(), options.outDir);
      mkdirSync(outDir, { recursive: true });
      writeFileSync(join(outDir, 'aipl-language-ecosystem-report.json'), `${JSON.stringify(report, null, 2)}\n`, 'utf8');
    }
    console.log(JSON.stringify(report, null, 2));
    return;
  }

  if (command === 'aipl-lint') {
    const options = parseOptions([secondArg, ...rest].filter(Boolean) as string[]);
    const filePath = ensureFile(fileArg);
    const report = lintAiplSource(readFileSync(filePath, 'utf8'), { sourceName: filePath });
    if (options.outDir) {
      const outDir = resolve(process.cwd(), options.outDir);
      mkdirSync(outDir, { recursive: true });
      writeFileSync(join(outDir, 'aipl-lint-report.json'), `${JSON.stringify(report, null, 2)}\n`, 'utf8');
      writeFileSync(join(outDir, 'aipl-lint-report.md'), renderAiplLintMarkdown(report), 'utf8');
    }
    console.log(JSON.stringify(report, null, 2));
    process.exitCode = report.status === 'failed' ? 2 : 0;
    return;
  }

  if (command === 'aipl-format') {
    const options = parseOptions([secondArg, ...rest].filter(Boolean) as string[]);
    const filePath = ensureFile(fileArg);
    const result = formatAiplSource(readFileSync(filePath, 'utf8'));
    if (options.outDir) {
      const outDir = resolve(process.cwd(), options.outDir);
      mkdirSync(outDir, { recursive: true });
      writeFileSync(join(outDir, basename(filePath)), result.formatted, 'utf8');
      writeFileSync(join(outDir, 'aipl-format-result.json'), `${JSON.stringify({ ...result, formatted: undefined }, null, 2)}\n`, 'utf8');
    } else {
      console.log(result.formatted);
    }
    process.exitCode = result.ok ? 0 : 2;
    return;
  }

  if (command === 'export') {
    const options = parseOptions([secondArg, ...rest].filter(Boolean) as string[]);
    const filePath = ensureFile(fileArg);
    const outDir = ensureOutDir(options.outDir);
    const compiled = compilePolicySource(readFileSync(filePath, 'utf8'), { sourceName: filePath, stage: options.stage ?? 'production' });
    if (!compiled.ok) {
      printDiagnostics(compiled.report.summary, compiled.report.diagnostics);
      process.exitCode = 1;
      return;
    }
    const target = options.target ?? 'all';
    const artifacts = target === 'all'
      ? exportAllCompilerTargets({ manifest: compiled.manifest, rego: compiled.rego })
      : [exportCompilerTarget({ manifest: compiled.manifest, rego: compiled.rego, target: target as CompilerTargetId })];
    const written = writeCompilerTargetArtifacts(artifacts, outDir);
    console.log(JSON.stringify({ ok: true, target, artifactCount: artifacts.length, written }, null, 2));
    return;
  }

  if (command === 'config-profile') {
    const options = parseOptions([fileArg, secondArg, ...rest].filter(Boolean) as string[]);
    const profile = buildConfigProfile(process.env);
    if (options.outDir) {
      const outDir = resolve(process.cwd(), options.outDir);
      mkdirSync(outDir, { recursive: true });
      writeFileSync(join(outDir, 'config-profile.json'), `${JSON.stringify(profile, null, 2)}\n`, 'utf8');
      writeFileSync(join(outDir, '.env.example'), profile.envTemplate, 'utf8');
      writeFileSync(join(outDir, '.env.docker.example'), profile.dockerEnvTemplate, 'utf8');
      console.log(JSON.stringify({ ok: true, artifacts: [join(outDir, 'config-profile.json'), join(outDir, '.env.example'), join(outDir, '.env.docker.example')], findings: profile.findings }, null, 2));
      return;
    }
    console.log(JSON.stringify(profile, null, 2));
    return;
  }

  if (command === 'security-hardening') {
    const options = parseOptions([secondArg, ...rest].filter(Boolean) as string[]);
    const filePath = ensureFile(fileArg);
    const outDir = ensureOutDir(options.outDir);
    const compiled = compilePolicySource(readFileSync(filePath, 'utf8'), { sourceName: filePath, stage: options.stage ?? 'production' });
    if (!compiled.ok) {
      printDiagnostics(compiled.report.summary, compiled.report.diagnostics);
      process.exitCode = 1;
      return;
    }
    const configProfile = buildConfigProfile(process.env);
    const report = buildSecurityHardeningReport({ config: configProfile.config, manifest: compiled.manifest, graph: compiled.graph });
    const artifacts = writeSecurityHardeningArtifacts(report, outDir);
    console.log(JSON.stringify({ ok: true, readiness: report.readiness, artifactCount: artifacts.length, artifacts }, null, 2));
    process.exitCode = report.readiness.status === 'blocked' ? 3 : 0;
    return;
  }

  if (command === 'enterprise-deployment') {
    const options = parseOptions([secondArg, ...rest].filter(Boolean) as string[]);
    const filePath = ensureFile(fileArg);
    const outDir = ensureOutDir(options.outDir);
    const compiled = compilePolicySource(readFileSync(filePath, 'utf8'), { sourceName: filePath, stage: options.stage ?? 'production' });
    if (!compiled.ok) {
      printDiagnostics(compiled.report.summary, compiled.report.diagnostics);
      process.exitCode = 1;
      return;
    }
    const bundle = buildEnterpriseDeploymentBundle({ compiled, env: process.env });
    const artifacts = writeEnterpriseDeploymentArtifacts(bundle, outDir);
    console.log(JSON.stringify({ ok: true, readiness: bundle.securityReport.readiness, artifactCount: artifacts.length, artifacts }, null, 2));
    process.exitCode = bundle.securityReport.readiness.status === 'blocked' ? 3 : 0;
    return;
  }

  if (command === 'final-gate') {
    const options = parseOptions([secondArg, ...rest].filter(Boolean) as string[]);
    const filePath = ensureFile(fileArg);
    const outDir = ensureOutDir(options.outDir);
    const compiled = compilePolicySource(readFileSync(filePath, 'utf8'), { sourceName: filePath, stage: options.stage ?? 'production' });
    if (!compiled.ok) {
      printDiagnostics(compiled.report.summary, compiled.report.diagnostics);
      process.exitCode = 1;
      return;
    }
    const defaultDecisionTrace = evaluateManifestDetailed(compiled.manifest, {
      action: 'execute_code',
      resource: 'mcp_server.prod_shell',
      actor: { id: 'final_gate_demo_agent', role: 'agent' },
      context: { risk_level: 'critical', stage: options.stage ?? 'production' }
    });
    const defaultAttackReport = buildAttackSimulationReport({
      manifest: compiled.manifest,
      complianceReport: compiled.complianceReport,
      graph: compiled.graph,
      profile: 'buyer-demo'
    });
    const evidenceRoom = buildEvidenceRoomBundle({
      manifest: compiled.manifest,
      graph: compiled.graph,
      complianceReport: compiled.complianceReport,
      compileReport: compiled.report,
      blastRadius: compiled.blastRadius,
      decisionTrace: defaultDecisionTrace,
      attackSimulationReport: defaultAttackReport,
      ledgerProof: { verification: { status: 'clean' }, events: [] },
      runtimeFabric: buildPdpRuntimeSummary(compiled.manifest, compiled.complianceReport),
      uiMetadata: compiled.uiMetadata
    });
    const commandCenter = buildCommandCenterModel({
      manifest: compiled.manifest,
      graph: compiled.graph,
      complianceReport: compiled.complianceReport,
      compileReport: compiled.report,
      uiMetadata: compiled.uiMetadata,
      blastRadius: compiled.blastRadius,
      evidenceCompletenessScore: evidenceRoom.completeness.score
    });
    const deployment = buildEnterpriseDeploymentBundle({ compiled, env: process.env });
    const bundle = buildFinalGateBundle({ compiled, evidenceRoom, commandCenter, deployment, rootDir: process.cwd() });
    const artifacts = writeFinalGateArtifacts(bundle, outDir);
    const materialized = options.materialize ? materializeBuyerRoomDocs(bundle, process.cwd()) : [];
    console.log(JSON.stringify({ ok: true, readiness: bundle.readiness, artifactCount: artifacts.length, materializedCount: materialized.length, artifacts, materialized }, null, 2));
    process.exitCode = bundle.readiness.status === 'blocked' ? 3 : 0;
    return;
  }


  if (command === 'ledger-v2-export') {
    const options = parseOptions([fileArg, secondArg, ...rest].filter(Boolean) as string[]);
    const ledgerDir = ensureLedgerDir(options.ledgerDir);
    const outDir = ensureOutDir(options.outDir);
    const signingKey = options.signingKey ?? process.env.AIPC_LEDGER_SIGNING_KEY;
    const exported = writeLedgerV2Export({
      ledgerDir,
      outDir,
      scope: options.scope ?? 'global',
      keyId: options.keyId,
      signingKey,
      retentionDays: options.retentionDays,
      legalHold: options.legalHold,
      legalHoldReason: options.reason
    });
    console.log(JSON.stringify({
      ok: true,
      checkpointId: exported.checkpoint.checkpointId,
      eventCount: exported.checkpoint.eventCount,
      merkleRoot: exported.checkpoint.merkleRoot,
      verificationStatus: exported.verification.status,
      artifacts: [
        join(outDir, 'merkle-checkpoint.json'),
        join(outDir, 'signed-events.json'),
        join(outDir, 'privacy-views.json'),
        join(outDir, 'ledger-v2-verification.json'),
        join(outDir, 'ledger-v2-review.md')
      ]
    }, null, 2));
    return;
  }

  if (command === 'ledger-v2-verify') {
    const options = parseOptions([fileArg, secondArg, ...rest].filter(Boolean) as string[]);
    const ledgerDir = ensureLedgerDir(options.ledgerDir);
    const checkpoint = options.checkpoint ? readMerkleCheckpoint(options.checkpoint) : undefined;
    const signingKey = options.signingKey ?? process.env.AIPC_LEDGER_SIGNING_KEY;
    const verification = buildLedgerV2Verification(ledgerDir, checkpoint, undefined, signingKey);
    console.log(JSON.stringify(verification, null, 2));
    process.exitCode = verification.status === 'clean' ? 0 : 3;
    return;
  }



  if (command === 'pack') {
    const action = fileArg;
    const actionTarget = secondArg;
    const options = parseOptions(rest.filter(Boolean) as string[]);
    const packsDir = resolve(process.cwd(), options.packsDir ?? 'packs');
    const marketplaceDir = resolve(process.cwd(), options.marketplaceDir ?? '.aipc-pack-marketplace');
    if (!action || action === 'list') {
      const catalog = getStarterPackCatalog();
      const registry = writePackRegistryIndex(packsDir);
      console.log(JSON.stringify({ ok: true, catalog, registry }, null, 2));
      return;
    }
    if (action === 'install') {
      if (!actionTarget) throw new Error('Missing pack name for aipc pack install.');
      const installed = installStarterPolicyPack(actionTarget, packsDir);
      console.log(JSON.stringify({ ok: true, action, pack: installed.manifest.name, installedDir: installed.installedDir, verification: installed.verification, registry: installed.registry }, null, 2));
      return;
    }
    if (action === 'remove') {
      if (!actionTarget) throw new Error('Missing pack name for aipc pack remove.');
      const registry = removePolicyPack(actionTarget, packsDir);
      console.log(JSON.stringify({ ok: true, action, removed: actionTarget, registry }, null, 2));
      return;
    }
    if (action === 'verify') {
      if (!actionTarget) throw new Error('Missing pack directory for aipc pack verify.');
      const verification = verifyPolicyPack(resolve(process.cwd(), actionTarget));
      console.log(JSON.stringify(verification, null, 2));
      process.exitCode = verification.status === 'valid' ? 0 : 3;
      return;
    }
    if (action === 'build') {
      if (!actionTarget) throw new Error('Missing pack directory for aipc pack build.');
      const manifest = buildLocalPolicyPack(resolve(process.cwd(), actionTarget));
      console.log(JSON.stringify({ ok: true, action, manifest }, null, 2));
      return;
    }
    if (action === 'publish-local') {
      if (!actionTarget) throw new Error('Missing pack directory for aipc pack publish-local.');
      const published = publishPolicyPackLocal(resolve(process.cwd(), actionTarget), marketplaceDir);
      console.log(JSON.stringify({ ok: true, action, pack: published.manifest.name, marketplaceDir, verification: published.verification, registry: published.registry }, null, 2));
      return;
    }
    if (action === 'manifest') {
      if (!actionTarget) throw new Error('Missing pack name for aipc pack manifest.');
      const manifest = buildPolicyPackManifest(actionTarget);
      console.log(JSON.stringify(manifest, null, 2));
      return;
    }
    throw new Error(`Unknown pack action: ${action}`);
  }

  if (command === 'registry-index') {
    const options = parseOptions([fileArg, secondArg, ...rest].filter(Boolean) as string[]);
    const registryDir = ensureRegistryDir(options.registryDir);
    console.log(JSON.stringify(readIndex(registryDir), null, 2));
    return;
  }

  if (command === 'registry-inspect') {
    const options = parseOptions([fileArg, secondArg, ...rest].filter(Boolean) as string[]);
    const registryDir = ensureRegistryDir(options.registryDir);
    const selector: RegistrySelector = {
      policyName: ensurePolicyName(options.policyName),
      version: options.version,
      stage: options.stage
    };
    const loaded = loadPolicyArtifactFromRegistry(registryDir, selector);
    console.log(JSON.stringify({
      selector: loaded.selector,
      entry: loaded.entry,
      manifest: loaded.manifest,
      complianceReport: loaded.complianceReport
    }, null, 2));
    return;
  }

  if (command === 'governance-report') {
    const options = parseOptions([fileArg, secondArg, ...rest].filter(Boolean) as string[]);
    const registryDir = ensureRegistryDir(options.registryDir);
    const policyName = ensurePolicyName(options.policyName);
    console.log(JSON.stringify(buildGovernanceReport(registryDir, policyName), null, 2));
    return;
  }

  if (command === 'governance-log') {
    const options = parseOptions([fileArg, secondArg, ...rest].filter(Boolean) as string[]);
    const registryDir = ensureRegistryDir(options.registryDir);
    console.log(JSON.stringify(readGovernanceEvents(registryDir, options.policyName), null, 2));
    return;
  }

  if (command === 'promote') {
    const options = parseOptions([fileArg, secondArg, ...rest].filter(Boolean) as string[]);
    const registryDir = ensureRegistryDir(options.registryDir);
    const policyName = ensurePolicyName(options.policyName);
    if (!options.version) {
      throw new Error('Missing --version value.');
    }
    if (!options.toStage) {
      throw new Error('Missing --to-stage value.');
    }
    const entry = updatePromotionMetadata(registryDir, { policyName, version: options.version }, {
      stage: options.toStage,
      proposedBy: options.proposedBy,
      approvedBy: options.approvedBy,
      approvedAt: options.approvedAt,
      promotedBy: options.promotedBy,
      changeReason: options.changeReason,
      promotionTicket: options.promotionTicket
    });
    console.log(JSON.stringify({ ok: true, entry, governance: buildGovernanceReport(registryDir, policyName) }, null, 2));
    return;
  }

  if (command === 'grant-waiver') {
    const options = parseOptions([fileArg, secondArg, ...rest].filter(Boolean) as string[]);
    const registryDir = ensureRegistryDir(options.registryDir);
    const policyName = ensurePolicyName(options.policyName);
    if (!options.version) {
      throw new Error('Missing --version value.');
    }
    if (!options.grantedBy) {
      throw new Error('Missing --granted-by value.');
    }
    if (!options.scope) {
      throw new Error('Missing --scope value.');
    }
    if (!options.changeReason) {
      throw new Error('Missing --change-reason value.');
    }
    const waiver = grantWaiver(registryDir, {
      policyName,
      version: options.version,
      grantedBy: options.grantedBy,
      scope: options.scope,
      reason: options.changeReason,
      expiresAt: options.expiresAt
    });
    console.log(JSON.stringify({ ok: true, waiver, governance: buildGovernanceReport(registryDir, policyName) }, null, 2));
    return;
  }

  if (command === 'serve-registry') {
    const options = parseOptions([fileArg, secondArg, ...rest].filter(Boolean) as string[]);
    const registryDir = ensureRegistryDir(options.registryDir);
    const selector: RegistrySelector = {
      policyName: ensurePolicyName(options.policyName),
      version: options.version,
      stage: options.stage
    };
    const approvalSecret = process.env.AIPC_APPROVAL_SECRET;
    startServer({
      engine: createPolicyEngine({ registryDir, selector, enforcementStage: options.stage, approvalSecret }),
      registryDir,
      selector
    }, options.host ?? '127.0.0.1', options.port ?? 4010, { approvalSecret });
    return;
  }

  if (command === 'ledger-verify') {
    const options = parseOptions([fileArg, secondArg, ...rest].filter(Boolean) as string[]);
    const ledgerDir = ensureLedgerDir(options.ledgerDir);
    console.log(JSON.stringify(verifyLedger(ledgerDir), null, 2));
    return;
  }

  if (command === 'ledger-events') {
    const options = parseOptions([fileArg, secondArg, ...rest].filter(Boolean) as string[]);
    const ledgerDir = ensureLedgerDir(options.ledgerDir);
    console.log(JSON.stringify(readLedgerEvents(ledgerDir), null, 2));
    return;
  }

  if (command === 'ledger-proof') {
    const options = parseOptions([fileArg, secondArg, ...rest].filter(Boolean) as string[]);
    const ledgerDir = ensureLedgerDir(options.ledgerDir);
    const outDir = ensureOutDir(options.outDir);
    const bundle = writeProofBundle(ledgerDir, {
      decisionId: options.decisionId,
      incidentId: options.incidentId,
      systemId: options.systemId
    }, outDir);
    console.log(JSON.stringify({
      ok: true,
      selector: bundle.selector,
      eventCount: bundle.chainSummary.eventCount,
      verificationStatus: bundle.verification.status,
      artifacts: [join(outDir, 'proof-bundle.json'), join(outDir, 'ledger-verification.json')]
    }, null, 2));
    return;
  }

  if (command === 'incident-open') {
    const options = parseOptions([fileArg, secondArg, ...rest].filter(Boolean) as string[]);
    const ledgerDir = ensureLedgerDir(options.ledgerDir);
    const systemId = ensureSystemId(options.systemId);
    if (!options.decisionId) throw new Error('Missing --decision-id value.');
    if (!options.reason) throw new Error('Missing --reason value.');
    const event = openIncident(ledgerDir, {
      decisionId: options.decisionId,
      incidentId: options.incidentId,
      systemId,
      modelId: options.modelId,
      modelVersion: options.modelVersion,
      policyName: options.policyName,
      policyVersion: options.version,
      riskClass: options.riskClass,
      severity: options.riskClass,
      actor: options.actor ?? 'incident_manager',
      humanResponsible: options.humanResponsible,
      systemOwner: options.systemOwner,
      systemDepartment: options.systemDepartment,
      reason: options.reason
    });
    console.log(JSON.stringify({ ok: true, incidentId: event.incidentId, event }, null, 2));
    return;
  }

  if (command === 'incident-close') {
    const options = parseOptions([fileArg, secondArg, ...rest].filter(Boolean) as string[]);
    const ledgerDir = ensureLedgerDir(options.ledgerDir);
    const systemId = ensureSystemId(options.systemId);
    if (!options.incidentId) throw new Error('Missing --incident-id value.');
    if (!options.reason) throw new Error('Missing --reason value.');
    const incidentResult = closeIncident(ledgerDir, {
      incidentId: options.incidentId,
      decisionId: options.decisionId,
      systemId,
      actor: options.actor ?? 'incident_manager',
      humanResponsible: options.humanResponsible,
      systemOwner: options.systemOwner,
      systemDepartment: options.systemDepartment,
      reason: options.reason,
      remediation: options.remediation,
      acceptedBy: options.acceptedBy,
      riskClass: options.riskClass
    });
    console.log(JSON.stringify({ ok: true, ...incidentResult }, null, 2));
    return;
  }

  if (command === 'incident-reconstruct') {
    const options = parseOptions([fileArg, secondArg, ...rest].filter(Boolean) as string[]);
    const ledgerDir = ensureLedgerDir(options.ledgerDir);
    const outDir = ensureOutDir(options.outDir);
    if (!options.incidentId) throw new Error('Missing --incident-id value.');
    const report = writeIncidentReconstruction(ledgerDir, options.incidentId, outDir);
    console.log(JSON.stringify({
      ok: true,
      incidentId: report.incidentId,
      decisionId: report.decisionId,
      status: report.status,
      verificationStatus: report.evidencePacket.verification.status,
      artifacts: [
        join(outDir, 'incident-reconstruction.json'),
        join(outDir, 'incident-timeline.json'),
        join(outDir, 'accountability-map.json'),
        join(outDir, 'control-failure-matrix.json'),
        join(outDir, 'evidence-packet.json'),
        join(outDir, 'buyer-legal-review-packet.md')
      ]
    }, null, 2));
    return;
  }

  if (command === 'compliance-diff') {
    const leftPath = ensureFile(fileArg);
    const rightPath = ensureFile(secondArg);
    const left = compilePolicySource(readFileSync(leftPath, 'utf8'), { sourceName: leftPath });
    const right = compilePolicySource(readFileSync(rightPath, 'utf8'), { sourceName: rightPath });

    if (!left.ok) {
      printDiagnostics(left.report.summary, left.report.diagnostics);
      process.exitCode = 1;
      return;
    }
    if (!right.ok) {
      printDiagnostics(right.report.summary, right.report.diagnostics);
      process.exitCode = 1;
      return;
    }

    const before = buildComplianceReport(left.manifest);
    const after = buildComplianceReport(right.manifest);
    console.log(JSON.stringify({
      policyName: right.manifest.policyName,
      fromPolicyVersion: left.manifest.version,
      toPolicyVersion: right.manifest.version,
      delta: diffComplianceReports(before, after),
      beforeSummary: before.summary,
      afterSummary: after.summary,
      beforeFrameworks: before.frameworkSummaries,
      afterFrameworks: after.frameworkSummaries,
      recommendations: after.recommendations
    }, null, 2));
    return;
  }

  if (command === 'diff') {
    const leftPath = ensureFile(fileArg);
    const rightPath = ensureFile(secondArg);
    const left = compilePolicySource(readFileSync(leftPath, 'utf8'), { sourceName: leftPath });
    const right = compilePolicySource(readFileSync(rightPath, 'utf8'), { sourceName: rightPath });

    if (!left.ok) {
      printDiagnostics(left.report.summary, left.report.diagnostics);
      process.exitCode = 1;
      return;
    }
    if (!right.ok) {
      printDiagnostics(right.report.summary, right.report.diagnostics);
      process.exitCode = 1;
      return;
    }

    console.log(JSON.stringify(diffManifests(left.manifest, right.manifest), null, 2));
    return;
  }

  if (command === 'migrate') {
    const options = parseOptions([secondArg, ...rest].filter(Boolean) as string[]);
    const filePath = ensureFile(fileArg);
    const fromVersion = options.fromVersion ?? 'v0';
    const toVersion = options.toVersion ?? 'v1';
    if (fromVersion !== 'v0' || toVersion !== 'v1') {
      throw new Error(`Unsupported migration path: ${fromVersion} -> ${toVersion}. Current supported path is v0 -> v1.`);
    }
    const migration = migratePolicySourceToV1(readFileSync(filePath, 'utf8'));
    if (!migration.ok || !migration.source) {
      printDiagnostics('Migration failed.', migration.diagnostics);
      process.exitCode = 1;
      return;
    }
    if (options.outDir) {
      const outDir = resolve(process.cwd(), options.outDir);
      mkdirSync(outDir, { recursive: true });
      const outputFile = join(outDir, basename(filePath).replace(/\.aipl$/i, '-v1.aipl'));
      writeFileSync(outputFile, migration.source, 'utf8');
      console.log(JSON.stringify({ ok: true, from: fromVersion, to: toVersion, outputFile }, null, 2));
      return;
    }
    console.log(migration.source);
    return;
  }


  if (command === 'apply') {
    const options = parseOptions([secondArg, ...rest].filter(Boolean) as string[]);
    const planPath = ensureFile(fileArg);
    const stateDir = ensureStateDir(options.stateDir);
    const plan = JSON.parse(readFileSync(planPath, 'utf8')) as PlanArtifact;
    const verification = verifyPlanHash(plan);
    if (!verification.ok) {
      throw new Error(`Plan hash mismatch before apply. Expected ${verification.expected}, received ${verification.actual}.`);
    }
    const applied = applyPlan({
      stateDir,
      plan,
      approvedBy: options.approvedBy,
      changeReason: options.changeReason,
      actor: options.actor
    });
    console.log(JSON.stringify({
      ok: true,
      policyName: applied.deployment.policyName,
      currentVersion: applied.deployment.currentVersion,
      previousVersion: applied.deployment.previousVersion,
      stateVersion: applied.appliedVersion.stateVersion,
      planHash: applied.appliedVersion.planHash,
      statePath: applied.statePath,
      event: applied.event
    }, null, 2));
    return;
  }

  if (command === 'rollback') {
    const options = parseOptions([fileArg, secondArg, ...rest].filter(Boolean) as string[]);
    const stateDir = ensureStateDir(options.stateDir);
    const policyName = ensurePolicyName(options.policyName);
    if (!options.changeReason) throw new Error('Missing --change-reason value.');
    const versions = listDeploymentVersions(stateDir, policyName);
    const currentVersion = versions.find((item) => item.version === versions.at(-1)?.version);
    const target = options.toVersion
      ? versions.find((item) => item.version === options.toVersion)
      : versions.length >= 2 ? versions[versions.length - 2] : undefined;
    const currentSnapshot = getCurrentSnapshot(stateDir, policyName);
    if (currentSnapshot && target && options.outDir) {
      const reversePlan = buildPlanFromArtifacts({
        policyName,
        from: currentSnapshot,
        to: stateVersionToSnapshot(policyName, target),
        stateDir,
        command: 'aipc rollback reverse-plan'
      });
      writePlanArtifacts(reversePlan, resolve(process.cwd(), options.outDir));
    }
    const rolledBack = rollbackState({
      stateDir,
      policyName,
      toVersion: options.toVersion,
      approvedBy: options.approvedBy,
      changeReason: options.changeReason,
      actor: options.actor
    });
    console.log(JSON.stringify(rolledBack, null, 2));
    return;
  }

  if (command === 'suspend') {
    const options = parseOptions([fileArg, secondArg, ...rest].filter(Boolean) as string[]);
    const stateDir = ensureStateDir(options.stateDir);
    const policyName = ensurePolicyName(options.policyName);
    if (!options.reason) throw new Error('Missing --reason value.');
    const suspension = suspendTarget({
      stateDir,
      policyName,
      target: options.target,
      reason: options.reason,
      actor: options.actor
    });
    console.log(JSON.stringify({ ok: true, suspension }, null, 2));
    return;
  }

  const options = parseOptions([secondArg, ...rest].filter(Boolean) as string[]);
  const filePath = ensureFile(fileArg);
  const source = readFileSync(filePath, 'utf8');
  const result = compilePolicySource(source, { sourceName: filePath, stage: options.stage });


  if (command === 'plan') {
    const stateDir = ensureStateDir(options.stateDir);
    const outDir = ensureOutDir(options.outDir);
    if (!result.ok) {
      printDiagnostics(result.report.summary, result.report.diagnostics);
      process.exitCode = 1;
      return;
    }
    const current = getCurrentSnapshot(stateDir, result.manifest.policyName);
    const plan = buildPlan({
      candidate: result,
      current,
      stateDir,
      command: `aipc plan ${fileArg}`
    });
    const written = writePlanArtifacts(plan, outDir);
    console.log(JSON.stringify({
      ok: true,
      policyName: plan.policyName,
      fromVersion: plan.fromVersion,
      toVersion: plan.toVersion,
      status: plan.status,
      exitCode: plan.exitCode,
      planHash: plan.planHash,
      artifacts: written
    }, null, 2));
    process.exitCode = plan.exitCode;
    return;
  }

  if (command === 'drift') {
    const stateDir = ensureStateDir(options.stateDir);
    if (!result.ok) {
      printDiagnostics(result.report.summary, result.report.diagnostics);
      process.exitCode = 1;
      return;
    }
    let runtimeArtifact: unknown = undefined;
    if (options.runtime) {
      const runtimePath = resolve(process.cwd(), options.runtime);
      if (existsSync(runtimePath)) {
        runtimeArtifact = JSON.parse(readFileSync(runtimePath, 'utf8'));
      } else {
        runtimeArtifact = { uncheckedRuntime: options.runtime };
      }
    }
    const report = buildDriftReport({ stateDir, manifest: result.manifest, runtimeArtifact });
    if (options.outDir) {
      const outDir = resolve(process.cwd(), options.outDir);
      mkdirSync(outDir, { recursive: true });
      writeFileSync(join(outDir, 'drift-report.json'), `${JSON.stringify(report, null, 2)}\n`, 'utf8');
    }
    console.log(JSON.stringify(report, null, 2));
    process.exitCode = report.severity === 'critical' ? 3 : report.severity === 'warning' ? 2 : 0;
    return;
  }

  if (command === 'validate') {
    if (!result.ok) {
      printDiagnostics(result.report.summary, result.report.diagnostics);
      process.exitCode = 1;
      return;
    }
    console.log(`VALID: ${result.report.summary}`);
    return;
  }

  if (command === 'inspect') {
    if (!result.ok) {
      printDiagnostics(result.report.summary, result.report.diagnostics);
      process.exitCode = 1;
      return;
    }
    console.log(JSON.stringify(result.manifest, null, 2));
    return;
  }

  if (command === 'graph') {
    if (!result.ok) {
      printDiagnostics(result.report.summary, result.report.diagnostics);
      process.exitCode = 1;
      return;
    }
    const formats = new Set(options.format ?? ['json', 'mermaid', 'dot']);
    let graphDiff: unknown = undefined;
    if (options.compareTo) {
      const comparePath = ensureFile(options.compareTo);
      const compareResult = compilePolicySource(readFileSync(comparePath, 'utf8'), { sourceName: comparePath, stage: options.stage });
      if (!compareResult.ok) {
        printDiagnostics(compareResult.report.summary, compareResult.report.diagnostics);
        process.exitCode = 1;
        return;
      }
      graphDiff = diffPermissionGraphs(compareResult.graph, result.graph);
    }
    if (options.outDir) {
      const outDir = resolve(process.cwd(), options.outDir);
      mkdirSync(outDir, { recursive: true });
      const written: string[] = [];
      if (formats.has('json')) {
        writeFileSync(join(outDir, 'graph.json'), `${JSON.stringify(result.graph, null, 2)}\n`, 'utf8');
        writeFileSync(join(outDir, 'graph-risk-paths.json'), `${JSON.stringify(result.graph.riskPaths, null, 2)}\n`, 'utf8');
        written.push(join(outDir, 'graph.json'), join(outDir, 'graph-risk-paths.json'));
      }
      if (formats.has('mermaid') || formats.has('mmd')) {
        writeFileSync(join(outDir, 'graph.mmd'), renderGraphMermaid(result.graph), 'utf8');
        written.push(join(outDir, 'graph.mmd'));
      }
      if (formats.has('dot')) {
        writeFileSync(join(outDir, 'graph.dot'), renderGraphDot(result.graph), 'utf8');
        written.push(join(outDir, 'graph.dot'));
      }
      writeFileSync(join(outDir, 'graph-risk-review.md'), renderGraphRiskReviewMarkdown(result.graph), 'utf8');
      written.push(join(outDir, 'graph-risk-review.md'));
      if (graphDiff) {
        writeFileSync(join(outDir, 'graph-diff.json'), `${JSON.stringify(graphDiff, null, 2)}\n`, 'utf8');
        written.push(join(outDir, 'graph-diff.json'));
      }
      console.log(JSON.stringify({ ok: true, policyName: result.graph.policyName, summary: result.graph.summary, artifacts: written }, null, 2));
      return;
    }
    console.log(JSON.stringify({ graph: result.graph, diff: graphDiff }, null, 2));
    return;
  }

  if (command === 'blast-radius') {
    if (!result.ok) {
      printDiagnostics(result.report.summary, result.report.diagnostics);
      process.exitCode = 1;
      return;
    }
    let scenario: BlastRadiusScenario | undefined = undefined;
    if (options.scenario) {
      scenario = JSON.parse(readFileSync(resolve(process.cwd(), options.scenario), 'utf8')) as BlastRadiusScenario;
    }
    const report = buildBlastRadiusReport({ manifest: result.manifest, graph: result.graph, scenario });
    if (options.outDir) {
      const outDir = resolve(process.cwd(), options.outDir);
      mkdirSync(outDir, { recursive: true });
      writeFileSync(join(outDir, 'blast-radius-report.json'), `${JSON.stringify(report, null, 2)}\n`, 'utf8');
      writeFileSync(join(outDir, 'blast-radius-report.md'), renderBlastRadiusMarkdown(report), 'utf8');
      console.log(JSON.stringify({ ok: true, policyName: report.policyName, score: report.score, level: report.level, artifacts: [join(outDir, 'blast-radius-report.json'), join(outDir, 'blast-radius-report.md')] }, null, 2));
      return;
    }
    console.log(JSON.stringify(report, null, 2));
    return;
  }


  if (command === 'runtime-fabric') {
    const outDir = ensureOutDir(options.outDir);
    if (!result.ok) {
      printDiagnostics(result.report.summary, result.report.diagnostics);
      process.exitCode = 1;
      return;
    }
    mkdirSync(outDir, { recursive: true });
    const pdpSummary = buildPdpRuntimeSummary(result.manifest, result.complianceReport);
    const opaBundle = buildOpaBundle(result.manifest, result.rego);
    const k8sBundle = buildKubernetesAdmissionBundle(result.manifest);
    const mcpTrust = readTrustConfig(options.trustConfig);
    const mcpReport = buildMcpGatewayReport(result.manifest, mcpTrust);
    const runtimeContract = {
      schemaVersion: 'aipc.runtime-fabric.v1',
      policyName: result.manifest.policyName,
      policyVersion: result.manifest.version,
      generatedAt: new Date().toISOString(),
      surfaces: {
        httpPdp: pdpSummary,
        webhookAdapter: buildWebhookAdapterContract(result.manifest),
        otelAdapter: buildOtelAdapterContract(),
        mcpGateway: mcpReport.catalog,
        pythonSdk: {
          path: 'packages/runtime-python/aipc_runtime.py',
          className: 'AipcPdpClient',
          failModeDefault: 'closed'
        }
      }
    };
    const written: string[] = [];
    const writeJson = (name: string, payload: unknown): void => {
      writeFileSync(join(outDir, name), `${JSON.stringify(payload, null, 2)}
`, 'utf8');
      written.push(join(outDir, name));
    };
    const writeText = (name: string, body: string): void => {
      const path = join(outDir, name);
      mkdirSync(dirname(path), { recursive: true });
      writeFileSync(path, body, 'utf8');
      written.push(path);
    };
    writeJson('pdp-runtime-summary.json', pdpSummary);
    writeJson('runtime-fabric-contract.json', runtimeContract);
    writeJson('webhook-adapter-contract.json', runtimeContract.surfaces.webhookAdapter);
    writeJson('otel-adapter-contract.json', runtimeContract.surfaces.otelAdapter);
    writeJson('mcp-gateway-report.json', mcpReport);
    writeJson('opa-bundle-index.json', opaBundle);
    for (const file of opaBundle.files) writeText(join('opa', file.path), file.content);
    writeJson('k8s-admission-index.json', k8sBundle);
    for (const file of k8sBundle.files) writeText(file.path, file.content);
    console.log(JSON.stringify({ ok: true, policyName: result.manifest.policyName, policyVersion: result.manifest.version, artifacts: written }, null, 2));
    return;
  }

  if (command === 'batch-decide') {
    const inputPath = ensureInput(options.input);
    if (!result.ok) {
      printDiagnostics(result.report.summary, result.report.diagnostics);
      process.exitCode = 1;
      return;
    }
    const payload = JSON.parse(readFileSync(inputPath, 'utf8')) as PdpBatchRequestEnvelope | RuntimeInput[];
    const pdp = createPdpRuntime(result.manifest, result.complianceReport, { stage: options.stage });
    const batch = pdp.batchDecide(payload);
    if (options.outDir) {
      const outDir = resolve(process.cwd(), options.outDir);
      mkdirSync(outDir, { recursive: true });
      writeFileSync(join(outDir, 'batch-decision.json'), `${JSON.stringify(batch, null, 2)}
`, 'utf8');
    }
    console.log(JSON.stringify(batch, null, 2));
    process.exitCode = batch.denied > 0 ? 2 : 0;
    return;
  }

  if (command === 'mcp-govern') {
    const inputPath = ensureInput(options.input);
    const outDir = options.outDir ? resolve(process.cwd(), options.outDir) : undefined;
    if (!result.ok) {
      printDiagnostics(result.report.summary, result.report.diagnostics);
      process.exitCode = 1;
      return;
    }
    const payload = JSON.parse(readFileSync(inputPath, 'utf8')) as McpToolCallRequest;
    const trust = readTrustConfig(options.trustConfig);
    const governance = evaluateMcpToolCall(result.manifest, payload, trust);
    const catalog = buildMcpToolCatalog(result.manifest, trust);
    if (outDir) {
      mkdirSync(outDir, { recursive: true });
      writeFileSync(join(outDir, 'mcp-tool-governance-result.json'), `${JSON.stringify(governance, null, 2)}
`, 'utf8');
      writeFileSync(join(outDir, 'mcp-tool-catalog.json'), `${JSON.stringify(catalog, null, 2)}
`, 'utf8');
      writeFileSync(join(outDir, 'mcp-ledger-events.json'), `${JSON.stringify(governance.ledgerEvents, null, 2)}
`, 'utf8');
    }
    console.log(JSON.stringify(governance, null, 2));
    process.exitCode = governance.gatewayDecision === 'allow' ? 0 : governance.gatewayDecision === 'approval_required' ? 2 : 3;
    return;
  }


  if (command === 'compliance-library') {
    if (!result.ok) {
      printDiagnostics(result.report.summary, result.report.diagnostics);
      process.exitCode = 1;
      return;
    }
    const report = result.complianceReport;
    const matrix = buildComplianceMatrixExport(report);
    const completeness = buildEvidenceCompleteness(report);
    const catalog = getFrameworkPackCatalog();
    if (options.outDir) {
      const outDir = resolve(process.cwd(), options.outDir);
      mkdirSync(outDir, { recursive: true });
      writeFileSync(join(outDir, 'framework-pack-catalog.json'), `${JSON.stringify(catalog, null, 2)}
`, 'utf8');
      writeFileSync(join(outDir, 'compliance-report.json'), `${JSON.stringify(report, null, 2)}
`, 'utf8');
      writeFileSync(join(outDir, 'compliance-matrix.json'), `${JSON.stringify(matrix, null, 2)}
`, 'utf8');
      writeFileSync(join(outDir, 'evidence-completeness.json'), `${JSON.stringify(completeness, null, 2)}
`, 'utf8');
      writeFileSync(join(outDir, 'compliance-library-report.md'), renderComplianceLibraryMarkdown(report), 'utf8');
    }
    console.log(JSON.stringify({
      ok: true,
      policyName: report.policyName,
      policyVersion: report.version,
      frameworkPacks: catalog.length,
      controls: report.summary.totalControls,
      evidenceCompletenessScore: completeness.score,
      outDir: options.outDir ? resolve(process.cwd(), options.outDir) : undefined
    }, null, 2));
    return;
  }


  if (command === 'attack-sim') {
    if (!result.ok) {
      printDiagnostics(result.report.summary, result.report.diagnostics);
      process.exitCode = 1;
      return;
    }
    let profile = (options.profile ?? 'owasp-agentic') as AttackProfileName;
    let scenarios = undefined;
    if (options.input) {
      const scenarioFile = parseAttackScenarioFile(readFileSync(resolve(process.cwd(), options.input), 'utf8'));
      profile = scenarioFile.profile ?? profile;
      scenarios = scenarioFile.scenarios;
    }
    const report = buildAttackSimulationReport({
      manifest: result.manifest,
      complianceReport: result.complianceReport,
      graph: result.graph,
      profile,
      scenarios
    });
    if (options.outDir) {
      const outDir = resolve(process.cwd(), options.outDir);
      mkdirSync(outDir, { recursive: true });
      writeFileSync(join(outDir, 'attack-simulation-report.json'), `${JSON.stringify(report, null, 2)}
`, 'utf8');
      writeFileSync(join(outDir, 'attack-simulation-report.md'), renderAttackSimulationMarkdown(report), 'utf8');
      writeFileSync(join(outDir, 'attack-evidence-artifact.json'), `${JSON.stringify(report.evidenceArtifact, null, 2)}
`, 'utf8');
    }
    console.log(JSON.stringify({
      ok: report.status !== 'failed',
      policyName: report.policyName,
      profile: report.profile,
      status: report.status,
      total: report.summary.total,
      blocked: report.summary.blocked,
      partiallyBlocked: report.summary.partiallyBlocked,
      notBlocked: report.summary.notBlocked,
      criticalFailures: report.summary.criticalFailures,
      outDir: options.outDir ? resolve(process.cwd(), options.outDir) : undefined
    }, null, 2));
    process.exitCode = report.status === 'passed' ? 0 : report.status === 'needs_review' ? 2 : 3;
    return;
  }

  if (command === 'test') {
    if (!result.ok) {
      printDiagnostics(result.report.summary, result.report.diagnostics);
      process.exitCode = 1;
      return;
    }
    if (!options.tests) {
      throw new Error('Missing --tests value.');
    }
    const suite = parsePolicyTestSuite(readFileSync(resolve(process.cwd(), options.tests), 'utf8'));
    const report = runPolicyTestSuite(result.manifest, result.complianceReport, suite);
    if (options.outDir) {
      const outDir = resolve(process.cwd(), options.outDir);
      mkdirSync(outDir, { recursive: true });
      writeFileSync(join(outDir, 'policy-test-report.json'), `${JSON.stringify(report, null, 2)}
`, 'utf8');
      writeFileSync(join(outDir, 'policy-test-report.md'), renderPolicyTestMarkdown(report), 'utf8');
      writeFileSync(join(outDir, 'policy-coverage.json'), `${JSON.stringify(report.coverage, null, 2)}
`, 'utf8');
      writeFileSync(join(outDir, 'golden-traces.json'), `${JSON.stringify(report.goldenTraces, null, 2)}
`, 'utf8');
    }
    console.log(JSON.stringify({
      ok: report.status === 'passed',
      suiteName: report.suiteName,
      policyName: report.policyName,
      total: report.summary.total,
      passed: report.summary.passed,
      failed: report.summary.failed,
      ruleCoverage: report.coverage.ruleCoverage,
      ciGate: report.ciGate
    }, null, 2));
    process.exitCode = report.ciGate.exitCode;
    return;
  }

  if (command === 'evidence-room' || command === 'command-center') {
    const outDir = ensureOutDir(options.outDir);
    if (!result.ok) {
      printDiagnostics(result.report.summary, result.report.diagnostics);
      process.exitCode = 1;
      return;
    }

    const decisionTrace = options.input
      ? evaluateManifestDetailed(result.manifest, parseRuntimeInput(ensureInput(options.input)), { enforcementStage: options.stage })
      : undefined;

    const policyTestReport = options.tests
      ? runPolicyTestSuite(result.manifest, result.complianceReport, parsePolicyTestSuite(readFileSync(resolve(process.cwd(), options.tests), 'utf8')))
      : undefined;

    const attackSimulationReport = buildAttackSimulationReport({
      manifest: result.manifest,
      graph: result.graph,
      profile: 'buyer-demo',
      complianceReport: result.complianceReport,
      scenarios: buildDefaultAttackScenarios(result.manifest, 'buyer-demo')
    });

    const ledgerProof = options.ledgerDir && existsSync(resolve(process.cwd(), options.ledgerDir))
      ? {
          verification: verifyLedger(resolve(process.cwd(), options.ledgerDir)),
          events: readLedgerEvents(resolve(process.cwd(), options.ledgerDir)).slice(0, 25)
        }
      : undefined;

    const evidenceRoom = buildEvidenceRoomBundle({
      manifest: result.manifest,
      graph: result.graph,
      complianceReport: result.complianceReport,
      compileReport: result.report,
      blastRadius: result.blastRadius,
      decisionTrace,
      policyTestReport,
      attackSimulationReport,
      ledgerProof,
      runtimeFabric: buildPdpRuntimeSummary(result.manifest, result.complianceReport),
      uiMetadata: result.uiMetadata
    });

    const evidenceOutDir = command === 'command-center' ? join(outDir, 'evidence-room') : outDir;
    const evidenceArtifacts = writeEvidenceRoomArtifacts(evidenceRoom, evidenceOutDir);

    let commandCenterArtifacts: string[] = [];
    if (command === 'command-center') {
      const model = buildCommandCenterModel({
        manifest: result.manifest,
        graph: result.graph,
        complianceReport: result.complianceReport,
        compileReport: result.report,
        uiMetadata: result.uiMetadata,
        blastRadius: result.blastRadius,
        evidenceCompletenessScore: evidenceRoom.completeness.score
      });
      commandCenterArtifacts = writeCommandCenterArtifacts(model, outDir);
      const webAppBundle = buildCommandCenterWebAppBundle(model);
      const webAppHtmlPath = join(outDir, 'command-center-app.html');
      const webAppJsonPath = join(outDir, 'command-center-web-app.json');
      const webAppGuidePath = join(outDir, 'command-center-web-app.md');
      writeFileSync(webAppHtmlPath, renderCommandCenterWebAppHtml(model, webAppBundle), 'utf8');
      writeFileSync(webAppJsonPath, `${JSON.stringify(webAppBundle, null, 2)}
`, 'utf8');
      writeFileSync(webAppGuidePath, renderCommandCenterWebAppMarkdown(webAppBundle), 'utf8');
      commandCenterArtifacts.push(webAppHtmlPath, webAppJsonPath, webAppGuidePath);
    }

    console.log(JSON.stringify({
      ok: true,
      command,
      policyName: result.manifest.policyName,
      policyVersion: result.manifest.version,
      evidenceCompletenessScore: evidenceRoom.completeness.score,
      personaPackets: evidenceRoom.personaPackets.map((packet) => packet.exportFileName),
      evidenceArtifacts,
      commandCenterArtifacts
    }, null, 2));
    return;
  }



  if (command === 'onboarding') {
    const outDir = ensureOutDir(options.outDir);
    if (!result.ok) {
      printDiagnostics(result.report.summary, result.report.diagnostics);
      process.exitCode = 1;
      return;
    }
    const model = buildGuidedOnboardingModel({
      manifest: result.manifest,
      graph: result.graph,
      complianceReport: result.complianceReport,
      compileReport: result.report,
      blastRadius: result.blastRadius,
      buyerMode: true
    });
    const artifacts = writeGuidedOnboardingArtifacts(model, outDir);
    console.log(JSON.stringify({
      ok: true,
      command,
      policyName: result.manifest.policyName,
      policyVersion: result.manifest.version,
      personaRoutes: model.personas.length,
      guidedTours: model.guidedTours.length,
      demoScenarios: model.demoScenarios.length,
      readiness: model.readiness.status,
      artifacts
    }, null, 2));
    return;
  }

  if (command === 'demo-scenarios') {
    const outDir = ensureOutDir(options.outDir);
    if (!result.ok) {
      printDiagnostics(result.report.summary, result.report.diagnostics);
      process.exitCode = 1;
      return;
    }
    const model = buildGuidedOnboardingModel({
      manifest: result.manifest,
      graph: result.graph,
      complianceReport: result.complianceReport,
      compileReport: result.report,
      blastRadius: result.blastRadius,
      buyerMode: true
    });
    const onboardingArtifacts = writeGuidedOnboardingArtifacts(model, join(outDir, 'onboarding'));
    const scenarioArtifacts = writeDemoScenarioArtifacts({
      manifest: result.manifest,
      graph: result.graph,
      complianceReport: result.complianceReport,
      compileReport: result.report,
      blastRadius: result.blastRadius,
      outDir: join(outDir, 'generated-evidence')
    });
    console.log(JSON.stringify({
      ok: true,
      command,
      policyName: result.manifest.policyName,
      demoScenarios: model.demoScenarios.map((scenario) => scenario.id),
      onboardingArtifacts,
      scenarioArtifacts
    }, null, 2));
    return;
  }

  if (command === 'compliance') {
    if (!result.ok) {
      printDiagnostics(result.report.summary, result.report.diagnostics);
      process.exitCode = 1;
      return;
    }
    console.log(JSON.stringify(buildComplianceReport(result.manifest), null, 2));
    return;
  }

  if (command === 'decide') {
    const inputPath = ensureInput(options.input);
    if (!result.ok) {
      printDiagnostics(result.report.summary, result.report.diagnostics);
      process.exitCode = 1;
      return;
    }
    const input = parseRuntimeInput(inputPath);
    const trace = evaluateManifestDetailed(result.manifest, input, { enforcementStage: options.stage });
    if (options.traceOut) {
      const outputPath = resolve(process.cwd(), options.traceOut);
      mkdirSync(dirname(outputPath), { recursive: true });
      writeFileSync(outputPath, `${JSON.stringify(trace, null, 2)}\n`, 'utf8');
    }
    console.log(JSON.stringify(trace, null, 2));
    return;
  }

  if (command === 'ledger-record') {
    const inputPath = ensureInput(options.input);
    const ledgerDir = ensureLedgerDir(options.ledgerDir);
    const systemId = ensureSystemId(options.systemId);
    if (!result.ok) {
      printDiagnostics(result.report.summary, result.report.diagnostics);
      process.exitCode = 1;
      return;
    }
    const input = parseRuntimeInput(inputPath);
    const trace = evaluateManifestDetailed(result.manifest, input, { enforcementStage: options.stage });
    const record = recordDecisionToLedger(ledgerDir, {
      manifest: result.manifest,
      complianceReport: result.complianceReport,
      decisionTrace: trace,
      systemId,
      modelId: options.modelId,
      modelVersion: options.modelVersion,
      promptPolicyPackVersion: options.promptPolicyPackVersion,
      actor: options.actor ?? String(input.actor?.id ?? input.actor?.email ?? input.actor?.role ?? 'runtime_actor'),
      humanResponsible: options.humanResponsible,
      systemOwner: options.systemOwner,
      systemDepartment: options.systemDepartment,
      riskClass: options.riskClass,
      redactionPaths: options.redactionPaths,
      sourceObject: { manifest: result.manifest, decisionTrace: trace }
    });
    console.log(JSON.stringify({
      ok: true,
      decisionId: trace.decisionId,
      primaryEvent: record.primaryEvent,
      relatedEvents: record.relatedEvents,
      verification: verifyLedger(ledgerDir)
    }, null, 2));
    return;
  }

  if (command === 'diligence') {
    const inputPath = ensureInput(options.input);
    const outDir = ensureOutDir(options.outDir);
    if (!result.ok) {
      printDiagnostics(result.report.summary, result.report.diagnostics);
      process.exitCode = 1;
      return;
    }
    const input = parseRuntimeInput(inputPath);
    const trace = evaluateManifestDetailed(result.manifest, input, { enforcementStage: options.stage });
    let comparedToManifest: any = undefined;
    let diff: any = undefined;
    if (options.compareTo) {
      const comparePath = ensureFile(options.compareTo);
      const compareResult = compilePolicySource(readFileSync(comparePath, 'utf8'), { sourceName: comparePath });
      if (!compareResult.ok) {
        printDiagnostics(compareResult.report.summary, compareResult.report.diagnostics);
        process.exitCode = 1;
        return;
      }
      comparedToManifest = compareResult.manifest;
      diff = diffManifests(compareResult.manifest, result.manifest);
    }
    const report = buildDiligenceReport({
      manifest: result.manifest,
      complianceReport: result.complianceReport,
      compileReport: result.report,
      decisionTrace: trace,
      promotion: toPromotionMetadata(options),
      diff,
      comparedTo: comparedToManifest ? { policyName: comparedToManifest.policyName, version: comparedToManifest.version } : undefined
    });
    const markdown = renderDiligenceMarkdown(report);
    mkdirSync(outDir, { recursive: true });
    writeFileSync(join(outDir, 'diligence-report.json'), `${JSON.stringify(report, null, 2)}\n`, 'utf8');
    writeFileSync(join(outDir, 'buyer-summary.md'), markdown, 'utf8');
    writeFileSync(join(outDir, 'decision-trace.json'), `${JSON.stringify(trace, null, 2)}\n`, 'utf8');
    writeFileSync(join(outDir, 'compliance-report.json'), `${JSON.stringify(result.complianceReport, null, 2)}\n`, 'utf8');
    if (diff) {
      writeFileSync(join(outDir, 'change-summary.json'), `${JSON.stringify(diff, null, 2)}\n`, 'utf8');
    }
    console.log(`Diligence package created for ${result.manifest.policyName}@${result.manifest.version}`);
    console.log(`Artifacts:`);
    console.log(`- ${join(outDir, 'diligence-report.json')}`);
    console.log(`- ${join(outDir, 'buyer-summary.md')}`);
    console.log(`- ${join(outDir, 'decision-trace.json')}`);
    console.log(`- ${join(outDir, 'compliance-report.json')}`);
    if (diff) {
      console.log(`- ${join(outDir, 'change-summary.json')}`);
    }
    return;
  }

  if (command === 'evidence') {
    const inputPath = ensureInput(options.input);
    const outDir = ensureOutDir(options.outDir);
    if (!result.ok) {
      printDiagnostics(result.report.summary, result.report.diagnostics);
      process.exitCode = 1;
      return;
    }
    const input = parseRuntimeInput(inputPath);
    const trace = evaluateManifestDetailed(result.manifest, input, { enforcementStage: options.stage });
    const promotion = toPromotionMetadata(options);
    const evidence = {
      schemaVersion: 'aipc.evidence.v0.3',
      generatedAt: new Date().toISOString(),
      policy: {
        policyName: result.manifest.policyName,
        version: result.manifest.version,
        stage: promotion.stage ?? result.manifest.lifecycle?.currentStage ?? 'draft'
      },
      promotion,
      manifest: result.manifest,
      complianceReport: result.complianceReport,
      compliancePosture: {
        overallPosture: result.complianceReport.summary.overallPosture,
        frameworkSummaries: result.complianceReport.frameworkSummaries,
        recommendations: result.complianceReport.recommendations
      },
      compileReport: result.report,
      decisionTrace: trace
    };
    mkdirSync(outDir, { recursive: true });
    writeFileSync(join(outDir, 'manifest.json'), `${JSON.stringify(result.manifest, null, 2)}\n`, 'utf8');
    writeFileSync(join(outDir, 'compliance-report.json'), `${JSON.stringify(result.complianceReport, null, 2)}\n`, 'utf8');
    writeFileSync(join(outDir, 'decision-trace.json'), `${JSON.stringify(trace, null, 2)}\n`, 'utf8');
    writeFileSync(join(outDir, 'evidence-package.json'), `${JSON.stringify(evidence, null, 2)}\n`, 'utf8');
    console.log(`Evidence package created for ${result.manifest.policyName}@${result.manifest.version}`);
    console.log(`Artifacts:`);
    console.log(`- ${join(outDir, 'manifest.json')}`);
    console.log(`- ${join(outDir, 'compliance-report.json')}`);
    console.log(`- ${join(outDir, 'decision-trace.json')}`);
    console.log(`- ${join(outDir, 'evidence-package.json')}`);
    return;
  }

  if (command === 'compile') {
    const outDir = ensureOutDir(options.outDir);
    if (!result.ok) {
      printDiagnostics(result.report.summary, result.report.diagnostics);
      process.exitCode = 1;
      return;
    }

    mkdirSync(outDir, { recursive: true });
    const requested = new Set(options.emit ?? ['manifest', 'graph', 'runtime', 'rego', 'ui', 'compliance', 'schema', 'risk', 'blast', 'domain', 'schemas', 'report']);
    const written: string[] = [];
    const writeJson = (fileName: string, payload: unknown): void => {
      writeFileSync(join(outDir, fileName), `${JSON.stringify(payload, null, 2)}
`, 'utf8');
      written.push(fileName);
    };
    if (requested.has('manifest')) writeJson('manifest.json', result.manifest);
    if (requested.has('graph')) {
      writeJson('graph.json', result.graph);
      writeFileSync(join(outDir, 'graph.mmd'), renderGraphMermaid(result.graph), 'utf8');
      written.push('graph.mmd');
    }
    if (requested.has('runtime')) writeJson('runtime-config.json', result.runtimeConfig);
    if (requested.has('rego')) {
      writeFileSync(join(outDir, 'policy.rego'), `${result.rego}
`, 'utf8');
      written.push('policy.rego');
    }
    if (requested.has('ui')) writeJson('ui-metadata.json', result.uiMetadata);
    if (requested.has('compliance')) writeJson('compliance-report.json', result.complianceReport);
    if (requested.has('schema')) writeJson('schema-contracts-report.json', result.schemaReport);
    if (requested.has('risk')) writeJson('risk-metadata.json', result.riskMetadata);
    if (requested.has('blast')) writeJson('blast-radius-report.json', result.blastRadius);
    if (requested.has('domain')) writeJson('domain-model.json', result.domainModel);
    if (requested.has('schemas')) writeJson('json-schemas.json', result.jsonSchemas);
    if (requested.has('report')) writeJson('compile-report.json', result.report);

    console.log(`Compiled ${result.manifest.policyName}@${result.manifest.version}`);
    console.log(`Artifacts:`);
    for (const artifact of written) {
      console.log(`- ${join(outDir, artifact)}`);
    }
    return;
  }

  if (command === 'register') {
    const registryDir = ensureRegistryDir(options.registryDir);
    if (!result.ok) {
      printDiagnostics(result.report.summary, result.report.diagnostics);
      process.exitCode = 1;
      return;
    }

    const registered = registerCompiledPolicy(result, registryDir, toPromotionMetadata(options));
    console.log(`${registered.alreadyPresent ? 'Already present' : 'Registered'}: ${registered.entry.policyName}@${registered.entry.version}`);
    console.log(`Artifact hash: ${registered.entry.artifactHash}`);
    console.log(`Artifact dir: ${registered.artifactDir}`);
    if (registered.entry.promotion) {
      console.log(`Promotion: ${JSON.stringify(registered.entry.promotion)}`);
    }
    return;
  }

  if (command === 'serve') {
    if (!result.ok) {
      printDiagnostics(result.report.summary, result.report.diagnostics);
      process.exitCode = 1;
      return;
    }
    const approvalSecret = process.env.AIPC_APPROVAL_SECRET;
    startServer({ engine: createPolicyEngine({ manifest: result.manifest, complianceReport: result.complianceReport, enforcementStage: options.stage, approvalSecret }) }, options.host ?? '127.0.0.1', options.port ?? 4010, { approvalSecret });
    return;
  }

  console.error(`Unknown command: ${command}`);
  printUsage();
  process.exitCode = 1;
}

function readTrustConfig(path?: string): McpGatewayTrustConfig {
  if (!path) {
    return { allowedServers: ['approved_mcp_gateway'], requireApprovalFor: ['code-exec', 'data-export', 'external-send', 'financial', 'identity', 'admin'] };
  }
  return JSON.parse(readFileSync(resolve(process.cwd(), path), 'utf8')) as McpGatewayTrustConfig;
}

const MAX_SERVE_BODY_BYTES = 1_048_576;
const MAX_SERVE_BATCH_SIZE = 100;
const DEFAULT_SERVE_READ_TIMEOUT_MS = 30_000;

class ServeHttpError extends Error {
  readonly statusCode: number;

  constructor(statusCode: number, message: string) {
    super(message);
    this.statusCode = statusCode;
    this.name = 'ServeHttpError';
  }
}

function isLoopbackHost(host: string): boolean {
  const normalized = host.trim().toLowerCase();
  return normalized === '127.0.0.1' || normalized === 'localhost' || normalized === '::1';
}

function safeKeyEqual(left: string, right: string): boolean {
  const a = Buffer.from(left, 'utf8');
  const b = Buffer.from(right, 'utf8');
  return a.length === b.length && timingSafeEqual(a, b);
}

function authenticateServeRequest(
  headers: Record<string, string | string[] | undefined>,
  apiKey: string | undefined,
  adminKey: string | undefined
): 'admin' | 'api' | 'none' {
  const authHeader = readCaseInsensitiveHeader(headers, 'authorization');
  const apiKeyHeader = readCaseInsensitiveHeader(headers, 'x-api-key');
  let candidate: string | undefined;
  if (authHeader) {
    const match = authHeader.match(/^Bearer\s+(.+)$/i);
    if (match) {
      candidate = match[1].trim();
    }
  } else if (apiKeyHeader) {
    candidate = apiKeyHeader.trim();
  }
  if (!candidate) {
    return 'none';
  }
  if (adminKey && safeKeyEqual(candidate, adminKey)) {
    return 'admin';
  }
  if (apiKey && safeKeyEqual(candidate, apiKey)) {
    return 'api';
  }
  return 'none';
}

function readCaseInsensitiveHeader(headers: Record<string, string | string[] | undefined>, name: string): string | undefined {
  const lowered = name.toLowerCase();
  for (const [k, v] of Object.entries(headers ?? {})) {
    if (k.toLowerCase() === lowered) {
      return Array.isArray(v) ? v[0] : v;
    }
  }
  return undefined;
}

export function createServeHttpHandler(state: ServerState, options: ServeServerOptions = {}) {
  const apiKey = options.apiKey ?? process.env.AIPC_SERVE_API_KEY;
  const adminKey = options.adminKey ?? process.env.AIPC_SERVE_ADMIN_KEY;
  const readTimeoutMs = options.readTimeoutMs ?? DEFAULT_SERVE_READ_TIMEOUT_MS;

  return (req: any, res: any): void => {
    const method = req.method ?? 'GET';
    const url = String(req.url ?? '/');
    const route = matchServiceRoute(method, url, state.engine.policyName);

    if (!route) {
      sendJson(res, 404, { error: 'Not found.' });
      return;
    }

    if (route.kind === 'platform-health') {
      sendJson(res, 200, { ok: true, status: 'ok' });
      return;
    }

    const callerRole = authenticateServeRequest(req.headers ?? {}, apiKey, adminKey);
    if (callerRole === 'none') {
      sendJson(res, 401, { error: 'Unauthorized: valid AIPC_SERVE_API_KEY or AIPC_SERVE_ADMIN_KEY is required.' }, responseHeaders(state));
      return;
    }

    if (route.kind === 'policy-reload') {
      if (callerRole !== 'admin') {
        sendJson(res, 403, { error: 'Forbidden: admin credential is required for /reload.' }, responseHeaders(state));
        return;
      }
      if (state.engine.source !== 'registry') {
        sendJson(res, 409, { error: 'Reload is only available for registry-backed servers.' }, responseHeaders(state));
        return;
      }
      try {
        state.engine = state.engine.refresh();
        sendJson(res, 200, {
          ok: true,
          policyName: state.engine.policyName,
          version: state.engine.policyVersion,
          source: state.engine.source,
          stage: state.engine.enforcementStage,
          selector: state.selector
        }, responseHeaders(state));
      } catch (error) {
        sendJson(res, 500, { error: error instanceof Error ? error.message : 'Reload failed.' }, responseHeaders(state));
      }
      return;
    }

    if (route.kind === 'policy-health') {
      sendJson(res, 200, {
        ok: true,
        policyName: state.engine.policyName,
        version: state.engine.policyVersion,
        source: state.engine.source,
        stage: state.engine.enforcementStage,
        selector: state.selector
      }, responseHeaders(state));
      return;
    }

    if (route.kind === 'policy-compliance') {
      sendJson(res, 200, state.engine.compliance(), responseHeaders(state));
      return;
    }

    if (route.kind === 'policy-governance') {
      if (!state.registryDir) {
        sendJson(res, 409, { error: 'Governance view is only available for registry-backed servers.' }, responseHeaders(state));
        return;
      }
      sendJson(res, 200, buildGovernanceReport(state.registryDir, state.engine.policyName), responseHeaders(state));
      return;
    }

    if (method === 'POST' && ['pdp-decide', 'pdp-trace', 'pdp-explain', 'pdp-batch-decide'].includes(route.kind)) {
      readJsonBody(req, MAX_SERVE_BODY_BYTES, readTimeoutMs)
        .then((body) => {
          if (route.kind === 'pdp-batch-decide') {
            if (!Array.isArray(body) && body && typeof body === 'object') {
              if ('failMode' in body || 'stage' in body || 'enforcementStage' in body) {
                throw new ServeHttpError(400, 'Client batch requests cannot override server failMode or enforcement stage.');
              }
            }
            const items = Array.isArray(body) ? body : Array.isArray(body?.decisions) ? body.decisions : [];
            if (!Array.isArray(body) && !Array.isArray(body?.decisions)) {
              throw new ServeHttpError(400, 'Batch payload must be an array or { decisions: [...] }.');
            }
            if (items.length > MAX_SERVE_BATCH_SIZE) {
              throw new ServeHttpError(413, `Batch size ${items.length} exceeds maximum allowed limit ${MAX_SERVE_BATCH_SIZE}.`);
            }
            const decisions = items.map((item: any) => {
              const trace = state.engine.decide(normalizeRuntimeInput(item));
              return {
                requestId: item?.requestId ?? trace.decisionId,
                policyName: trace.policyName,
                policyVersion: trace.policyVersion,
                finalEffect: trace.finalEffect,
                allow: trace.finalEffect === 'allow',
                deny: trace.finalEffect === 'deny',
                trace
              };
            });
            sendJson(res, 200, {
              schemaVersion: 'aipc.pdp-batch-decision.v1',
              requestId: body?.requestId ?? 'http-batch',
              generatedAt: new Date().toISOString(),
              policyName: state.engine.policyName,
              policyVersion: state.engine.policyVersion,
              total: decisions.length,
              allowed: decisions.filter((item: any) => item.allow).length,
              denied: decisions.filter((item: any) => item.deny).length,
              decisions
            }, responseHeaders(state));
            return;
          }
          const trace = state.engine.decide(normalizeRuntimeInput(body));
          if (route.kind === 'pdp-trace') {
            sendJson(res, 200, trace, responseHeaders(state));
            return;
          }
          if (route.kind === 'pdp-explain') {
            sendJson(res, 200, {
              schemaVersion: 'aipc.pdp-explain.v1',
              requestId: body?.requestId ?? trace.decisionId,
              generatedAt: new Date().toISOString(),
              policyName: trace.policyName,
              policyVersion: trace.policyVersion,
              finalEffect: trace.finalEffect,
              explanation: trace.explanation,
              winningRules: trace.winningRules,
              approvalSummary: trace.approvalSummary,
              lifecycleSummary: trace.lifecycleSummary,
              recommendedNextSteps: trace.finalEffect === 'allow' ? ['Preserve the decision id and trace for evidence linkage.'] : ['Review denied rule, missing approval, lifecycle gate, or default-deny posture before retrying.']
            }, responseHeaders(state));
            return;
          }
          sendJson(res, 200, {
            schemaVersion: 'aipc.pdp-decision.v1',
            requestId: body?.requestId ?? trace.decisionId,
            generatedAt: new Date().toISOString(),
            policyName: trace.policyName,
            policyVersion: trace.policyVersion,
            finalEffect: trace.finalEffect,
            allow: trace.finalEffect === 'allow',
            deny: trace.finalEffect === 'deny',
            trace
          }, responseHeaders(state));
        })
        .catch((error) => {
          const status = error instanceof ServeHttpError ? error.statusCode : 400;
          const headers = { ...responseHeaders(state), ...(status === 413 ? { connection: 'close' } : {}) };
          sendJson(res, status, { error: error instanceof Error ? error.message : 'Invalid JSON body.' }, headers);
          if (status === 413) {
            req.resume?.();
            (setTimeout(() => req.destroy?.(), 250) as any).unref?.();
          }
        });
      return;
    }

    if (method === 'POST' && ['policy-decide', 'policy-trace', 'policy-diligence'].includes(route.kind)) {
      readJsonBody(req, MAX_SERVE_BODY_BYTES, readTimeoutMs)
        .then((body) => {
          const input = normalizeRuntimeInput(body);
          if (route.kind === 'policy-decide') {
            const trace = state.engine.decide(input);
            sendJson(res, 200, {
              policyName: trace.policyName,
              policyVersion: trace.policyVersion,
              finalEffect: trace.finalEffect,
              winningRules: trace.winningRules,
              explanation: trace.explanation,
              lifecycleSummary: trace.lifecycleSummary,
              precedenceSummary: trace.precedenceSummary,
              approvalSummary: trace.approvalSummary
            }, responseHeaders(state));
            return;
          }
          if (route.kind === 'policy-trace') {
            sendJson(res, 200, state.engine.decide(input), responseHeaders(state));
            return;
          }
          const report = state.engine.diligence(input);
          sendJson(res, 200, {
            report,
            markdown: renderDiligenceMarkdown(report)
          }, responseHeaders(state));
        })
        .catch((error) => {
          const status = error instanceof ServeHttpError ? error.statusCode : 400;
          const headers = { ...responseHeaders(state), ...(status === 413 ? { connection: 'close' } : {}) };
          sendJson(res, status, { error: error instanceof Error ? error.message : 'Invalid JSON body.' }, headers);
          if (status === 413) {
            req.resume?.();
            (setTimeout(() => req.destroy?.(), 250) as any).unref?.();
          }
        });
      return;
    }

    sendJson(res, 405, { error: 'Method not allowed.' }, responseHeaders(state));
  };
}

export function startServer(state: ServerState, host: string, port: number, options: ServeServerOptions = {}): ReturnType<typeof createServer> {
  const apiKey = options.apiKey ?? process.env.AIPC_SERVE_API_KEY;
  const adminKey = options.adminKey ?? process.env.AIPC_SERVE_ADMIN_KEY;
  if (!isLoopbackHost(host) && !apiKey && !adminKey) {
    throw new Error(
      `Refusing to bind non-loopback host '${host}' without AIPC_SERVE_API_KEY or AIPC_SERVE_ADMIN_KEY configured.`
    );
  }

  const server = createServer(createServeHttpHandler(state, options));
  server.listen(port, host, () => {
    console.log(`AIPC integration service listening on http://${host}:${port}`);
    console.log(`Policy:`);
    console.log(`- ${state.engine.policyName}@${state.engine.policyVersion}`);
    if (state.selector) {
      console.log(`Selector:`);
      console.log(`- ${JSON.stringify(state.selector)}`);
    }
    console.log(`Endpoints:`);
    console.log(`- GET  /health`);
    console.log(`- POST /v1/decide`);
    console.log(`- POST /v1/trace`);
    console.log(`- POST /v1/explain`);
    console.log(`- POST /v1/batch-decide`);
    console.log(`- GET  /v1/policies/${state.engine.policyName}/health`);
    console.log(`- POST /v1/policies/${state.engine.policyName}/decide`);
    console.log(`- POST /v1/policies/${state.engine.policyName}/trace`);
    console.log(`- GET  /v1/policies/${state.engine.policyName}/compliance`);
    console.log(`- GET  /v1/policies/${state.engine.policyName}/governance`);
    console.log(`- POST /v1/policies/${state.engine.policyName}/diligence`);
    if (state.engine.source === 'registry') {
      console.log(`- POST /v1/policies/${state.engine.policyName}/reload`);
    }
  });
  return server;
}

function readJsonBody(req: any, maxBytes = MAX_SERVE_BODY_BYTES, timeoutMs = DEFAULT_SERVE_READ_TIMEOUT_MS): Promise<any> {
  return new Promise((resolveBody, rejectBody) => {
    const contentLength = Number(req.headers?.['content-length'] ?? 0);
    if (Number.isFinite(contentLength) && contentLength > maxBytes) {
      rejectBody(new ServeHttpError(413, `Request payload exceeds ${maxBytes} byte limit.`));
      return;
    }

    const chunks: any[] = [];
    let totalBytes = 0;
    let settled = false;

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      if (typeof req.destroy === 'function') req.destroy();
      rejectBody(new ServeHttpError(408, 'Request body read timed out.'));
    }, timeoutMs);

    const finishError = (err: unknown) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      rejectBody(err);
    };

    req.on('data', (chunk: any) => {
      if (settled) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      totalBytes += buf.length;
      if (totalBytes > maxBytes) {
        settled = true;
        clearTimeout(timer);
        chunks.length = 0;
        rejectBody(new ServeHttpError(413, `Request payload exceeds ${maxBytes} byte limit.`));
        return;
      }
      chunks.push(buf);
    });
    req.on('end', () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        const text = Buffer.concat(chunks).toString('utf8');
        resolveBody(JSON.parse(text || '{}'));
      } catch (error) {
        rejectBody(new ServeHttpError(400, error instanceof Error ? error.message : 'Invalid JSON body.'));
      }
    });
    req.on('error', finishError);
  });
}

function normalizeRuntimeInput(body: any): RuntimeInput {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new ServeHttpError(400, 'Request payload must be a JSON object.');
  }
  if ('failMode' in body || 'stage' in body || 'enforcementStage' in body) {
    throw new ServeHttpError(400, 'Client requests cannot specify failMode, stage, or enforcementStage.');
  }
  let source = body;
  if ('input' in body) {
    if (!body.input || typeof body.input !== 'object' || Array.isArray(body.input)) {
      throw new ServeHttpError(400, 'Request input field must be an object.');
    }
    if ('input' in body.input) {
      throw new ServeHttpError(400, 'Nested input.input smuggling is forbidden.');
    }
    if ('failMode' in body.input || 'stage' in body.input || 'enforcementStage' in body.input) {
      throw new ServeHttpError(400, 'Client input cannot specify failMode, stage, or enforcementStage.');
    }
    source = body.input;
  }
  return {
    action: String(source?.action ?? 'unknown_action'),
    resource: String(source?.resource ?? 'unknown_resource'),
    actor: source?.actor,
    data: source?.data,
    context: source?.context,
    audit: source?.audit,
    approvalTokens: Array.isArray(source?.approvalTokens) ? source.approvalTokens : undefined
  };
}

function responseHeaders(state: ServerState): Record<string, string> {
  return {
    'x-aipc-policy-name': state.engine.policyName,
    'x-aipc-policy-version': state.engine.policyVersion,
    'x-aipc-policy-stage': state.engine.enforcementStage ?? 'unspecified'
  };
}

function matchServiceRoute(method: string, url: string, policyName: string):
  | { kind: 'platform-health' }
  | { kind: 'pdp-decide' | 'pdp-trace' | 'pdp-explain' | 'pdp-batch-decide' }
  | { kind: 'policy-health' | 'policy-decide' | 'policy-trace' | 'policy-compliance' | 'policy-governance' | 'policy-diligence' | 'policy-reload' }
  | null {
  const pathname = url.split('?', 1)[0];
  if (method === 'GET' && pathname === '/health') {
    return { kind: 'platform-health' };
  }
  if (method === 'POST' && pathname === '/v1/decide') return { kind: 'pdp-decide' };
  if (method === 'POST' && pathname === '/v1/trace') return { kind: 'pdp-trace' };
  if (method === 'POST' && pathname === '/v1/explain') return { kind: 'pdp-explain' };
  if (method === 'POST' && pathname === '/v1/batch-decide') return { kind: 'pdp-batch-decide' };
  const base = `/v1/policies/${policyName}`;
  if (pathname === `${base}/health` && method === 'GET') return { kind: 'policy-health' };
  if (pathname === `${base}/decide` && method === 'POST') return { kind: 'policy-decide' };
  if (pathname === `${base}/trace` && method === 'POST') return { kind: 'policy-trace' };
  if (pathname === `${base}/compliance` && method === 'GET') return { kind: 'policy-compliance' };
  if (pathname === `${base}/governance` && method === 'GET') return { kind: 'policy-governance' };
  if (pathname === `${base}/diligence` && method === 'POST') return { kind: 'policy-diligence' };
  if (pathname === `${base}/reload` && method === 'POST') return { kind: 'policy-reload' };
  return null;
}

if (typeof require !== 'undefined' && require.main === module) {
  main();
}
