import { routeGroup } from './operational-route-contract';
export const mcpRouteGroup = routeGroup('mcp', 'MCP tool discovery and governed tool-call API.', [
  { method: 'GET', path: '/v1/mcp/tools', role: 'read', returns: 'McpToolCatalog' },
  { method: 'POST', path: '/v1/mcp/tool-call', role: 'safe-evaluate', returns: 'McpToolGovernanceResult' }
]);
