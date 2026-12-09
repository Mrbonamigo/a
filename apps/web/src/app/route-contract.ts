import { CommandCenterScreenContract, CommandCenterScreenId } from '../../../../packages/ui-command-center/src';

export type AipcPersonaMode = 'ciso' | 'platform_engineering' | 'legal_compliance' | 'buyer_viewer' | 'founder_internal';

export interface AppRouteViewModel {
  id: CommandCenterScreenId;
  route: string;
  title: string;
  personaPrimary: AipcPersonaMode[];
  proves: string;
  buyerModeSafe: boolean;
  dataBinding: 'api' | 'artifact-adapter' | 'local-demo-seed';
  apiPath: string;
  safeDemoActions: string[];
  hiddenInBuyerMode: string[];
  emptyState: string;
}

const ROUTE_TO_API: Record<CommandCenterScreenId, string> = {
  command_center: '/v1/command-center',
  policy_studio: '/v1/policies/:name/compile',
  agent_graph: '/v1/policies/:name/graph',
  plan_review: '/v1/policies/:name/plan',
  blast_radius: '/v1/policies/:name/blast-radius',
  compliance_matrix: '/v1/compliance/:policyName',
  decision_explorer: '/v1/decide',
  incident_reconstruction: '/v1/incidents/:id/reconstruct',
  evidence_room: '/v1/evidence/bundles',
  registry: '/v1/registry',
  test_lab: '/v1/tests/run',
  mcp_tools: '/v1/mcp/tool-call'
};

const PERSONAS: Record<CommandCenterScreenId, AipcPersonaMode[]> = {
  command_center: ['ciso', 'platform_engineering', 'legal_compliance', 'buyer_viewer', 'founder_internal'],
  policy_studio: ['platform_engineering', 'founder_internal'],
  agent_graph: ['ciso', 'platform_engineering', 'buyer_viewer'],
  plan_review: ['platform_engineering', 'founder_internal'],
  blast_radius: ['ciso', 'platform_engineering', 'buyer_viewer'],
  compliance_matrix: ['legal_compliance', 'ciso', 'buyer_viewer'],
  decision_explorer: ['ciso', 'platform_engineering', 'founder_internal'],
  incident_reconstruction: ['legal_compliance', 'ciso', 'founder_internal'],
  evidence_room: ['legal_compliance', 'ciso', 'platform_engineering', 'buyer_viewer'],
  registry: ['platform_engineering', 'founder_internal'],
  test_lab: ['platform_engineering', 'ciso'],
  mcp_tools: ['platform_engineering', 'ciso', 'buyer_viewer']
};

export function buildAppRoute(screen: CommandCenterScreenContract): AppRouteViewModel {
  return {
    id: screen.id,
    route: screen.route,
    title: screen.title,
    personaPrimary: PERSONAS[screen.id],
    proves: screen.proves,
    buyerModeSafe: screen.buyerModeSafe,
    dataBinding: screen.buyerModeSafe ? 'api' : 'artifact-adapter',
    apiPath: ROUTE_TO_API[screen.id],
    safeDemoActions: screen.primaryActions.filter((action) => !/approve|reject|apply|promote|rollback|record/i.test(action)),
    hiddenInBuyerMode: screen.buyerModeSafe ? [] : ['mutation actions', 'raw runtime payloads', 'unredacted prompts', 'state-changing buttons'],
    emptyState: screen.emptyState
  };
}
