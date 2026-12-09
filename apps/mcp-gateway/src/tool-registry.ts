import { createHash } from 'crypto';
import { NormalizedManifest } from '../../../packages/aipl-ast/src';
import { buildMcpToolCatalog, classifyMcpTool, type McpGatewayCatalog, type McpGatewayTrustConfig, type McpToolDescriptor, type McpTrustStatus } from '../../../packages/mcp-gateway/src';
import { DEMO_MCP_TOOLS } from './demo-tools';

export interface ExecutableToolRegistryEntry extends McpToolDescriptor {
  classification: ReturnType<typeof classifyMcpTool>;
  trustStatus: McpTrustStatus;
  schemaHash: string;
  driftStatus: 'baseline' | 'changed' | 'untracked';
  allowedOperations: string[];
}

export interface ExecutableToolRegistry {
  schemaVersion: 'aipc.executable-mcp-tool-registry.v1';
  policyName: string;
  policyVersion: string;
  generatedAt: string;
  tools: ExecutableToolRegistryEntry[];
  catalog: McpGatewayCatalog;
  driftCandidates: string[];
}

export function createExecutableToolRegistry(manifest: NormalizedManifest, trustConfig: McpGatewayTrustConfig = { allowedServers: [] }): ExecutableToolRegistry {
  const catalog = buildMcpToolCatalog(manifest, trustConfig);
  const policyTools = catalog.tools.map((tool) => toRegistryEntry(tool, trustConfig));
  const demoTools = Object.values(DEMO_MCP_TOOLS)
    .filter((tool) => !policyTools.some((existing) => existing.name === tool.name))
    .map((tool) => toRegistryEntry(tool, trustConfig));
  const tools = [...policyTools, ...demoTools].sort((left, right) => left.name.localeCompare(right.name));
  return {
    schemaVersion: 'aipc.executable-mcp-tool-registry.v1',
    policyName: manifest.policyName,
    policyVersion: manifest.version,
    generatedAt: new Date().toISOString(),
    tools,
    catalog,
    driftCandidates: tools.filter((tool) => tool.driftStatus === 'changed').map((tool) => tool.name)
  };
}

export function findTool(registry: ExecutableToolRegistry, name: string): ExecutableToolRegistryEntry | undefined {
  return registry.tools.find((tool) => tool.name === name);
}

export function detectToolSchemaDrift(tool: McpToolDescriptor, trustedToolSchemas?: Record<string, string>): 'baseline' | 'changed' | 'untracked' {
  const trusted = trustedToolSchemas?.[tool.name];
  if (!trusted) return 'untracked';
  return trusted === hashJson(tool.inputSchema ?? {}) ? 'baseline' : 'changed';
}

function toRegistryEntry(tool: McpToolDescriptor & { trustStatus?: McpTrustStatus; schemaHash?: string }, trustConfig: McpGatewayTrustConfig): ExecutableToolRegistryEntry {
  const classification = classifyMcpTool(tool);
  const schemaHash = tool.schemaHash ?? hashJson(tool.inputSchema ?? {});
  const driftStatus = detectToolSchemaDrift(tool, trustConfig.trustedToolSchemas);
  return {
    ...tool,
    classification,
    trustStatus: tool.trustStatus ?? ((trustConfig.blockedServers ?? []).includes(tool.server) ? 'blocked' : trustConfig.allowedServers.includes(tool.server) ? 'approved' : 'untrusted'),
    schemaHash,
    driftStatus,
    allowedOperations: tool.actions ?? []
  };
}

function hashJson(value: unknown): string {
  return createHash('sha256').update(JSON.stringify(value)).digest('hex');
}
