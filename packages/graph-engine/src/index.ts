import { AgenticBlock, AiplValue, ComplianceReport, NormalizedManifest, NormalizedRule, Requirement } from '../../aipl-ast/src';

export type PermissionGraphNodeKind =
  | 'policy'
  | 'ai_system'
  | 'agent'
  | 'tool'
  | 'data_source'
  | 'action'
  | 'approval_workflow'
  | 'evidence_policy'
  | 'memory_policy'
  | 'incident_policy'
  | 'deployment'
  | 'regulatory_profile'
  | 'rule'
  | 'compliance_control';

export type PermissionGraphEdgeKind =
  | 'declares'
  | 'uses_tool'
  | 'accesses_data'
  | 'allows_action'
  | 'forbids_action'
  | 'requires_approval'
  | 'requires_evidence'
  | 'uses_memory_policy'
  | 'triggers_incident_policy'
  | 'deployed_as'
  | 'mapped_to_framework'
  | 'enforced_by_rule'
  | 'covers_control';

export type PermissionGraphRiskLevel = 'low' | 'medium' | 'high' | 'critical';
export type RiskPathKind = 'external_action_path' | 'restricted_data_path' | 'no_owner_path' | 'no_evidence_path' | 'missing_approval_path' | 'tool_chain_escalation_path';

export interface PermissionGraphNode {
  id: string;
  kind: PermissionGraphNodeKind;
  label: string;
  entityName: string;
  riskLevel?: PermissionGraphRiskLevel;
  metadata: Record<string, unknown>;
}

export interface PermissionGraphEdge {
  id: string;
  from: string;
  to: string;
  kind: PermissionGraphEdgeKind;
  label: string;
  riskLevel?: PermissionGraphRiskLevel;
  metadata: Record<string, unknown>;
}

export interface PermissionGraphRiskPath {
  id: string;
  kind: RiskPathKind;
  severity: PermissionGraphRiskLevel;
  title: string;
  path: string[];
  explanation: string;
  recommendedControl: string;
}

export interface PermissionGraphSummary {
  nodeCount: number;
  edgeCount: number;
  agentCount: number;
  toolCount: number;
  dataSourceCount: number;
  actionCount: number;
  approvalWorkflowCount: number;
  evidencePolicyCount: number;
  riskPathCount: number;
  criticalRiskPathCount: number;
}


export interface PermissionGraphDiff {
  schemaVersion: 'aipc.permission-graph-diff.v1';
  policyName: string;
  fromVersion: string;
  toVersion: string;
  addedNodes: PermissionGraphNode[];
  removedNodes: PermissionGraphNode[];
  addedEdges: PermissionGraphEdge[];
  removedEdges: PermissionGraphEdge[];
  addedRiskPaths: PermissionGraphRiskPath[];
  removedRiskPaths: PermissionGraphRiskPath[];
  summary: {
    addedNodeCount: number;
    removedNodeCount: number;
    addedEdgeCount: number;
    removedEdgeCount: number;
    addedRiskPathCount: number;
    removedRiskPathCount: number;
    criticalRiskPathDelta: number;
  };
}

export interface PermissionGraph {
  schemaVersion: 'aipc.permission-graph.v1';
  policyName: string;
  policyVersion: string;
  generatedFromManifestSchema: string;
  nodes: PermissionGraphNode[];
  edges: PermissionGraphEdge[];
  riskPaths: PermissionGraphRiskPath[];
  summary: PermissionGraphSummary;
}

export interface RuntimeConfigArtifact {
  schemaVersion: 'aipc.runtime-config.v1';
  policyName: string;
  policyVersion: string;
  stage: string;
  defaultEffect: string;
  failMode: 'closed' | 'open';
  decisionSurfaces: Array<{
    ruleId: string;
    ruleName: string;
    effect: string;
    actions: string[];
    resources: string[];
    approvals: string[];
    auditLevels: string[];
    maxRisk?: string;
  }>;
  agents: Array<{
    name: string;
    owner?: string;
    autonomy?: string;
    tools: string[];
    forbiddenActions: string[];
  }>;
  toolRiskIndex: Record<string, string>;
  evidenceRequired: string[];
}

export interface UiMetadataArtifact {
  schemaVersion: 'aipc.ui-metadata.v1';
  policyName: string;
  policyVersion: string;
  commandCenter: {
    headline: string;
    cards: Array<{ id: string; label: string; value: string | number; meaning: string }>;
    recommendedNextExport: string;
  };
  screens: Array<{
    id: string;
    title: string;
    proves: string;
    primaryEntities: string[];
    exports: string[];
    emptyState?: string;
  }>;
  entityIndex: Array<{ kind: string; name: string; risk?: string; owner?: string }>;
}

export function buildPermissionGraph(manifest: NormalizedManifest, complianceReport?: ComplianceReport): PermissionGraph {
  const nodes = new Map<string, PermissionGraphNode>();
  const edges = new Map<string, PermissionGraphEdge>();
  const policyId = nodeId('policy', manifest.policyName);

  addNode(nodes, {
    id: policyId,
    kind: 'policy',
    label: `${manifest.policyName}@${manifest.version}`,
    entityName: manifest.policyName,
    riskLevel: inferPolicyRisk(manifest),
    metadata: {
      version: manifest.version,
      defaultEffect: manifest.defaultEffect,
      stage: manifest.lifecycle?.currentStage ?? 'draft',
      sourceSchemaVersion: manifest.sourceSchemaVersion
    }
  });

  for (const rule of manifest.rules) {
    const ruleId = nodeId('rule', rule.id);
    addNode(nodes, {
      id: ruleId,
      kind: 'rule',
      label: rule.name,
      entityName: rule.name,
      riskLevel: inferRuleRisk(rule),
      metadata: {
        effect: rule.effect,
        actions: rule.target.actions,
        resources: rule.target.resources,
        require: rule.require,
        tags: rule.tags
      }
    });
    addEdge(edges, policyId, ruleId, 'declares', 'declares rule', inferRuleRisk(rule), { ruleId: rule.id });
  }

  const agentic = manifest.agentic;
  const agents = agentic?.agents ?? [];
  const tools = agentic?.tools ?? [];
  const dataSources = agentic?.dataSources ?? [];
  const actions = agentic?.actions ?? [];
  const approvals = agentic?.approvalWorkflows ?? [];
  const evidence = agentic?.evidencePolicies ?? [];
  const memory = agentic?.memoryPolicies ?? [];
  const incidents = agentic?.incidentPolicies ?? [];
  const deployments = agentic?.deployments ?? [];
  const regulatoryProfiles = agentic?.regulatoryProfiles ?? [];

  for (const block of [
    ...agents,
    ...tools,
    ...dataSources,
    ...actions,
    ...approvals,
    ...evidence,
    ...memory,
    ...incidents,
    ...deployments,
    ...regulatoryProfiles
  ]) {
    addBlockNode(nodes, block);
    addEdge(edges, policyId, nodeId(block.kind, block.name), 'declares', `declares ${block.kind}`, inferBlockRisk(block), {});
  }

  for (const agent of agents) {
    const agentId = nodeId('agent', agent.name);
    for (const tool of fieldArray(agent, 'tools')) {
      const toolId = nodeId('tool', tool);
      ensurePlaceholder(nodes, toolId, 'tool', tool, 'Referenced tool without matching block');
      addEdge(edges, agentId, toolId, 'uses_tool', 'uses tool', inferToolNameRisk(tools, tool), { agent: agent.name, tool });
    }
    for (const action of fieldArray(agent, 'allowed_actions')) {
      const actionId = nodeId('action', action);
      ensurePlaceholder(nodes, actionId, 'action', action, 'Allowed action without matching action block');
      addEdge(edges, agentId, actionId, 'allows_action', 'allows action', inferActionNameRisk(actions, action), { agent: agent.name, action });
    }
    for (const action of fieldArray(agent, 'forbidden_actions')) {
      const actionId = nodeId('action', action);
      ensurePlaceholder(nodes, actionId, 'action', action, 'Forbidden action without matching action block');
      addEdge(edges, agentId, actionId, 'forbids_action', 'forbids action', 'medium', { agent: agent.name, action });
    }
    for (const workflow of fieldArray(agent, 'approval_required_for')) {
      const workflowId = nodeId('approval_workflow', workflow.split('.').pop() ?? workflow);
      ensurePlaceholder(nodes, workflowId, 'approval_workflow', workflow, 'Approval reference without matching block');
      addEdge(edges, agentId, workflowId, 'requires_approval', 'requires approval', 'high', { agent: agent.name, workflow });
    }
  }

  for (const tool of tools) {
    const toolId = nodeId('tool', tool.name);
    for (const dataSource of fieldArray(tool, 'data_access')) {
      const canonical = dataSource.split('.')[0];
      const dataId = nodeId('data_source', canonical);
      ensurePlaceholder(nodes, dataId, 'data_source', canonical, 'Data reference inferred from tool data_access');
      addEdge(edges, toolId, dataId, 'accesses_data', 'accesses data', inferDataNameRisk(dataSources, canonical), { tool: tool.name, dataSource });
    }
    for (const action of fieldArray(tool, 'actions')) {
      const actionId = nodeId('action', action);
      ensurePlaceholder(nodes, actionId, 'action', action, 'Action inferred from tool actions');
      addEdge(edges, toolId, actionId, 'allows_action', 'performs action', inferToolBlockRisk(tool), { tool: tool.name, action });
    }
    const approval = stringField(tool, 'requires_approval');
    if (approval && approval !== 'false') {
      const approvalName = approval.split('.').pop() ?? approval;
      const approvalId = nodeId('approval_workflow', approvalName);
      ensurePlaceholder(nodes, approvalId, 'approval_workflow', approvalName, 'Approval reference inferred from tool requires_approval');
      addEdge(edges, toolId, approvalId, 'requires_approval', 'requires approval', 'high', { tool: tool.name, approval });
    }
  }

  for (const rule of manifest.rules) {
    const ruleId = nodeId('rule', rule.id);
    for (const action of rule.target.actions) {
      const actionId = nodeId('action', action);
      ensurePlaceholder(nodes, actionId, 'action', action, 'Action inferred from rule target');
      addEdge(edges, ruleId, actionId, rule.effect === 'allow' ? 'allows_action' : 'forbids_action', `${rule.effect}s action`, inferRuleRisk(rule), { ruleName: rule.name });
    }
    for (const resource of rule.target.resources) {
      const dataId = nodeId('data_source', resource.split('.')[0]);
      ensurePlaceholder(nodes, dataId, 'data_source', resource.split('.')[0], 'Resource inferred from rule target');
      addEdge(edges, ruleId, dataId, 'accesses_data', 'targets resource', inferRuleRisk(rule), { ruleName: rule.name, resource });
    }
    for (const requirement of rule.require) {
      if (requirement.kind === 'approval') {
        const approvalId = nodeId('approval_workflow', String(requirement.mode));
        ensurePlaceholder(nodes, approvalId, 'approval_workflow', String(requirement.mode), 'Approval inferred from rule requirement');
        addEdge(edges, ruleId, approvalId, 'requires_approval', 'requires approval', 'high', { ruleName: rule.name, requirement });
      }
      if (requirement.kind === 'audit') {
        for (const evidencePolicy of evidence.length > 0 ? evidence : [{ kind: 'evidence_policy', name: `${manifest.policyName}_default_evidence`, fields: {} } as AgenticBlock]) {
          const evidenceId = nodeId('evidence_policy', evidencePolicy.name);
          ensurePlaceholder(nodes, evidenceId, 'evidence_policy', evidencePolicy.name, 'Evidence inferred from audit requirement');
          addEdge(edges, ruleId, evidenceId, 'requires_evidence', 'requires evidence', 'medium', { ruleName: rule.name, auditLevel: requirement.level });
        }
      }
    }
  }

  if (complianceReport) {
    for (const control of complianceReport.controls.filter((item) => item.applicable)) {
      const controlId = nodeId('compliance_control', `${control.framework}:${control.controlId}`);
      addNode(nodes, {
        id: controlId,
        kind: 'compliance_control',
        label: `${control.framework} ${control.controlId}`,
        entityName: control.controlId,
        riskLevel: control.status === 'not_covered' ? 'high' : control.status === 'partially_covered' ? 'medium' : 'low',
        metadata: { framework: control.framework, status: control.status, title: control.title, coverage: control.coverage }
      });
      addEdge(edges, policyId, controlId, 'mapped_to_framework', 'mapped to framework', control.status === 'not_covered' ? 'high' : 'low', { status: control.status });
      for (const ruleName of control.contributingRuleNames) {
        const rule = manifest.rules.find((item) => item.name === ruleName);
        if (rule) {
          addEdge(edges, nodeId('rule', rule.id), controlId, 'covers_control', 'covers control', 'low', { ruleName });
        }
      }
    }
  }

  const graphNodes = [...nodes.values()].sort((left, right) => left.id.localeCompare(right.id));
  const graphEdges = [...edges.values()].sort((left, right) => left.id.localeCompare(right.id));
  const riskPaths = detectRiskPaths(graphNodes, graphEdges, manifest);

  return {
    schemaVersion: 'aipc.permission-graph.v1',
    policyName: manifest.policyName,
    policyVersion: manifest.version,
    generatedFromManifestSchema: manifest.schemaVersion,
    nodes: graphNodes,
    edges: graphEdges,
    riskPaths,
    summary: {
      nodeCount: graphNodes.length,
      edgeCount: graphEdges.length,
      agentCount: graphNodes.filter((item) => item.kind === 'agent').length,
      toolCount: graphNodes.filter((item) => item.kind === 'tool').length,
      dataSourceCount: graphNodes.filter((item) => item.kind === 'data_source').length,
      actionCount: graphNodes.filter((item) => item.kind === 'action').length,
      approvalWorkflowCount: graphNodes.filter((item) => item.kind === 'approval_workflow').length,
      evidencePolicyCount: graphNodes.filter((item) => item.kind === 'evidence_policy').length,
      riskPathCount: riskPaths.length,
      criticalRiskPathCount: riskPaths.filter((item) => item.severity === 'critical').length
    }
  };
}

export function buildRuntimeConfig(manifest: NormalizedManifest): RuntimeConfigArtifact {
  const deployments = manifest.agentic?.deployments ?? [];
  const failMode = deployments.some((deployment) => stringField(deployment, 'fail_mode') === 'open') ? 'open' : 'closed';
  const tools = manifest.agentic?.tools ?? [];
  const evidencePolicies = manifest.agentic?.evidencePolicies ?? [];

  return {
    schemaVersion: 'aipc.runtime-config.v1',
    policyName: manifest.policyName,
    policyVersion: manifest.version,
    stage: manifest.lifecycle?.currentStage ?? 'draft',
    defaultEffect: manifest.defaultEffect,
    failMode,
    decisionSurfaces: manifest.rules.map((rule) => ({
      ruleId: rule.id,
      ruleName: rule.name,
      effect: rule.effect,
      actions: rule.target.actions,
      resources: rule.target.resources,
      approvals: rule.require.filter((item) => item.kind === 'approval').map((item) => String(item.mode)),
      auditLevels: rule.require.filter((item) => item.kind === 'audit').map((item) => String(item.level)),
      maxRisk: rule.require.find((item) => item.kind === 'max_risk')?.level
    })),
    agents: (manifest.agentic?.agents ?? []).map((agent) => ({
      name: agent.name,
      owner: stringField(agent, 'owner'),
      autonomy: stringField(agent, 'autonomy'),
      tools: fieldArray(agent, 'tools'),
      forbiddenActions: fieldArray(agent, 'forbidden_actions')
    })),
    toolRiskIndex: Object.fromEntries(tools.map((tool) => [tool.name, stringField(tool, 'risk') ?? 'unknown'])),
    evidenceRequired: evidencePolicies.map((policy) => policy.name)
  };
}

export function buildUiMetadata(manifest: NormalizedManifest, graph: PermissionGraph): UiMetadataArtifact {
  const stage = manifest.lifecycle?.currentStage ?? 'draft';
  return {
    schemaVersion: 'aipc.ui-metadata.v1',
    policyName: manifest.policyName,
    policyVersion: manifest.version,
    commandCenter: {
      headline: `${manifest.policyName} governs ${graph.summary.agentCount} agent(s), ${graph.summary.toolCount} tool(s), and ${graph.summary.actionCount} action surface(s) in ${stage}.`,
      cards: [
        { id: 'agents', label: 'Agents', value: graph.summary.agentCount, meaning: 'Operational AI actors declared in AIPL.' },
        { id: 'tools', label: 'Tools', value: graph.summary.toolCount, meaning: 'Callable surfaces that can be governed before action.' },
        { id: 'risk_paths', label: 'Risk paths', value: graph.summary.riskPathCount, meaning: 'Paths that need review before production deployment.' },
        { id: 'critical_paths', label: 'Critical paths', value: graph.summary.criticalRiskPathCount, meaning: 'Paths that can materially affect safety, data, money, or external actions.' }
      ],
      recommendedNextExport: graph.summary.criticalRiskPathCount > 0 ? 'graph-risk-review.md' : 'buyer-summary.md'
    },
    screens: [
      { id: 'policy-studio', title: 'Policy Studio', proves: 'The policy is declared, parsed and diagnosable as code.', primaryEntities: ['policy', 'rule'], exports: ['manifest.json', 'compile-report.json'] },
      { id: 'agent-graph', title: 'Agent Graph', proves: 'Agents, tools, data, actions, approvals and evidence are linked into an inspectable permission graph.', primaryEntities: ['agent', 'tool', 'data_source', 'action'], exports: ['graph.json', 'graph.mmd'] },
      { id: 'plan-review', title: 'Plan Review', proves: 'Future policy changes can be reviewed before apply.', primaryEntities: ['policy', 'rule'], exports: ['plan-summary.md'], emptyState: 'Plan engine arrives in PACK-04.' },
      { id: 'blast-radius', title: 'Blast Radius', proves: 'Risk paths are visible and ready for scoring.', primaryEntities: ['agent', 'tool', 'action'], exports: ['risk-metadata.json'], emptyState: 'Full simulator arrives in PACK-07.' },
      { id: 'compliance-matrix', title: 'Compliance Matrix', proves: 'Technical governance controls are mapped to frameworks with explicit gaps.', primaryEntities: ['compliance_control'], exports: ['compliance-report.json'] },
      { id: 'evidence-room', title: 'Evidence Room', proves: 'Artifacts are organized for buyer, CISO, legal/compliance and platform review.', primaryEntities: ['policy', 'evidence_policy'], exports: ['evidence-package.json'], emptyState: 'Full Evidence Room arrives in PACK-14.' }
    ],
    entityIndex: graph.nodes
      .filter((node) => !['rule', 'policy', 'compliance_control'].includes(node.kind))
      .map((node) => ({ kind: node.kind, name: node.entityName, risk: node.riskLevel, owner: String(node.metadata.owner ?? '') || undefined }))
  };
}

export function renderGraphMermaid(graph: PermissionGraph): string {
  const lines = ['flowchart LR'];
  for (const node of graph.nodes) {
    lines.push(`  ${safeMermaidId(node.id)}["${escapeMermaid(node.label)}"]`);
  }
  for (const edge of graph.edges) {
    lines.push(`  ${safeMermaidId(edge.from)} -->|${escapeMermaid(edge.label)}| ${safeMermaidId(edge.to)}`);
  }
  return `${lines.join('\n')}\n`;
}

export function renderGraphDot(graph: PermissionGraph): string {
  const lines = [
    'digraph AIPC_Permission_Graph {',
    '  rankdir=LR;',
    '  node [shape=box, style=rounded];'
  ];
  for (const node of graph.nodes) {
    lines.push(`  "${escapeDot(node.id)}" [label="${escapeDot(node.label)}\n${escapeDot(node.kind)}"];`);
  }
  for (const edge of graph.edges) {
    lines.push(`  "${escapeDot(edge.from)}" -> "${escapeDot(edge.to)}" [label="${escapeDot(edge.label)}"];`);
  }
  lines.push('}');
  return `${lines.join('\n')}\n`;
}

export function diffPermissionGraphs(from: PermissionGraph, to: PermissionGraph): PermissionGraphDiff {
  const fromNodes = new Map(from.nodes.map((node) => [node.id, node]));
  const toNodes = new Map(to.nodes.map((node) => [node.id, node]));
  const fromEdges = new Map(from.edges.map((edge) => [edge.id, edge]));
  const toEdges = new Map(to.edges.map((edge) => [edge.id, edge]));
  const fromRiskPaths = new Map(from.riskPaths.map((path) => [path.id, path]));
  const toRiskPaths = new Map(to.riskPaths.map((path) => [path.id, path]));
  const addedNodes = to.nodes.filter((node) => !fromNodes.has(node.id));
  const removedNodes = from.nodes.filter((node) => !toNodes.has(node.id));
  const addedEdges = to.edges.filter((edge) => !fromEdges.has(edge.id));
  const removedEdges = from.edges.filter((edge) => !toEdges.has(edge.id));
  const addedRiskPaths = to.riskPaths.filter((path) => !fromRiskPaths.has(path.id));
  const removedRiskPaths = from.riskPaths.filter((path) => !toRiskPaths.has(path.id));
  return {
    schemaVersion: 'aipc.permission-graph-diff.v1',
    policyName: to.policyName,
    fromVersion: from.policyVersion,
    toVersion: to.policyVersion,
    addedNodes,
    removedNodes,
    addedEdges,
    removedEdges,
    addedRiskPaths,
    removedRiskPaths,
    summary: {
      addedNodeCount: addedNodes.length,
      removedNodeCount: removedNodes.length,
      addedEdgeCount: addedEdges.length,
      removedEdgeCount: removedEdges.length,
      addedRiskPathCount: addedRiskPaths.length,
      removedRiskPathCount: removedRiskPaths.length,
      criticalRiskPathDelta: to.summary.criticalRiskPathCount - from.summary.criticalRiskPathCount
    }
  };
}

export function renderGraphRiskReviewMarkdown(graph: PermissionGraph): string {
  const lines = [
    `# Agent Permission Graph Risk Review`,
    ``,
    `**Policy:** ${graph.policyName}@${graph.policyVersion}`,
    `**Nodes:** ${graph.summary.nodeCount}`,
    `**Edges:** ${graph.summary.edgeCount}`,
    `**Risk paths:** ${graph.summary.riskPathCount}`,
    `**Critical paths:** ${graph.summary.criticalRiskPathCount}`,
    ``,
    `## What this proves`,
    `The graph links agents, tools, data, actions, approval workflows and evidence paths into a reviewable control surface.`,
    ``,
    `## Risk paths`,
    ...graph.riskPaths.map((path) => `- **${path.severity}** ${path.title}: ${path.explanation} Recommended control: ${path.recommendedControl}`),
    graph.riskPaths.length === 0 ? '- No graph-derived risk path detected.' : '',
    ``,
    `## Export guidance`,
    `Use graph.json for machine review, graph.mmd for lightweight diagrams, graph.dot for Graphviz, and graph-risk-review.md for buyer/CISO review.`
  ].filter((line) => line !== '');
  return `${lines.join('\n')}\n`;
}

function detectRiskPaths(nodes: PermissionGraphNode[], edges: PermissionGraphEdge[], manifest: NormalizedManifest): PermissionGraphRiskPath[] {
  const paths: PermissionGraphRiskPath[] = [];
  const hasApprovalEdges = new Set(edges.filter((edge) => edge.kind === 'requires_approval').map((edge) => edge.from));
  const hasEvidenceEdges = new Set(edges.filter((edge) => edge.kind === 'requires_evidence').map((edge) => edge.from));

  for (const node of nodes) {
    if (node.kind === 'agent' && !node.metadata.owner) {
      paths.push({
        id: `risk.no-owner.${node.entityName}`,
        kind: 'no_owner_path',
        severity: 'high',
        title: `Agent '${node.entityName}' has no accountable owner`,
        path: [node.id],
        explanation: 'Agent ownership is a first-class governance primitive. Missing owner weakens diligence and incident reconstruction.',
        recommendedControl: 'Add owner to the agent block and ensure ownership appears in evidence exports.'
      });
    }
    if (node.kind === 'tool' && ['external_send', 'code_exec', 'data_export', 'financial', 'admin', 'critical'].includes(String(node.metadata.risk))) {
      if (!hasApprovalEdges.has(node.id)) {
        paths.push({
          id: `risk.missing-approval.${node.entityName}`,
          kind: 'missing_approval_path',
          severity: String(node.metadata.risk) === 'critical' || String(node.metadata.risk) === 'code_exec' ? 'critical' : 'high',
          title: `High-impact tool '${node.entityName}' has no approval edge`,
          path: [node.id],
          explanation: 'High-impact agent tools should be approval-by-default or deny-by-default before runtime enforcement.',
          recommendedControl: 'Link the tool to approval_workflow through requires_approval or rule-level approval requirements.'
        });
      }
    }
    if (node.kind === 'data_source' && ['restricted', 'confidential'].includes(String(node.metadata.classification)) && !edges.some((edge) => edge.to === node.id && edge.kind === 'requires_evidence')) {
      paths.push({
        id: `risk.restricted-data.${node.entityName}`,
        kind: 'restricted_data_path',
        severity: String(node.metadata.classification) === 'restricted' ? 'critical' : 'high',
        title: `Sensitive data source '${node.entityName}' needs explicit evidence linkage`,
        path: [node.id],
        explanation: 'Restricted or confidential data touched by agents should carry evidence and retention policy metadata.',
        recommendedControl: 'Add evidence_policy and connect sensitive rules/tools to audit or evidence requirements.'
      });
    }
  }

  for (const rule of manifest.rules) {
    const ruleId = nodeId('rule', rule.id);
    const highImpact = rule.target.actions.some((action) => /send|execute|release|delete|export|admin|payment|transfer|code/i.test(action));
    if (rule.effect === 'allow' && highImpact && !hasApprovalEdges.has(ruleId)) {
      paths.push({
        id: `risk.external-action.${rule.id}`,
        kind: 'external_action_path',
        severity: 'high',
        title: `Rule '${rule.name}' allows high-impact actions without graph approval`,
        path: [ruleId, ...rule.target.actions.map((action) => nodeId('action', action))],
        explanation: 'Allow rules over external, financial or destructive actions need visible approval and evidence paths.',
        recommendedControl: 'Add approval(...) and audit(...) requirements or an AIPL v1 approval_workflow.'
      });
    }
    if (rule.effect === 'allow' && highImpact && !hasEvidenceEdges.has(ruleId)) {
      paths.push({
        id: `risk.no-evidence.${rule.id}`,
        kind: 'no_evidence_path',
        severity: 'medium',
        title: `Rule '${rule.name}' does not emit an evidence path`,
        path: [ruleId],
        explanation: 'Evidence-free allows are hard to defend in diligence, compliance review and incident reconstruction.',
        recommendedControl: 'Add audit("standard") or audit("full") and ensure evidence policy retention is configured.'
      });
    }
  }

  return paths.sort((left, right) => severityRank(right.severity) - severityRank(left.severity) || left.id.localeCompare(right.id));
}

function addBlockNode(nodes: Map<string, PermissionGraphNode>, block: AgenticBlock): void {
  addNode(nodes, {
    id: nodeId(block.kind, block.name),
    kind: block.kind,
    label: block.name,
    entityName: block.name,
    riskLevel: inferBlockRisk(block),
    metadata: { ...block.fields, owner: stringField(block, 'owner') }
  });
}

function ensurePlaceholder(nodes: Map<string, PermissionGraphNode>, id: string, kind: PermissionGraphNodeKind, label: string, reason: string): void {
  if (nodes.has(id)) return;
  addNode(nodes, {
    id,
    kind,
    label,
    entityName: label,
    riskLevel: 'medium',
    metadata: { inferred: true, reason }
  });
}

function addNode(nodes: Map<string, PermissionGraphNode>, node: PermissionGraphNode): void {
  nodes.set(node.id, node);
}

function addEdge(edges: Map<string, PermissionGraphEdge>, from: string, to: string, kind: PermissionGraphEdgeKind, label: string, riskLevel: PermissionGraphRiskLevel | undefined, metadata: Record<string, unknown>): void {
  const id = `${kind}:${from}->${to}`;
  edges.set(id, { id, from, to, kind, label, riskLevel, metadata });
}

function nodeId(kind: string, name: string): string {
  return `${kind}:${String(name).replace(/[^a-zA-Z0-9_.:-]+/g, '_')}`;
}

function inferPolicyRisk(manifest: NormalizedManifest): PermissionGraphRiskLevel {
  const ruleRisk = manifest.rules.map(inferRuleRisk);
  if (ruleRisk.includes('critical')) return 'critical';
  if (ruleRisk.includes('high')) return 'high';
  if (ruleRisk.includes('medium')) return 'medium';
  return 'low';
}

function inferRuleRisk(rule: NormalizedRule): PermissionGraphRiskLevel {
  const body = JSON.stringify(rule).toLowerCase();
  if (/critical|execute_transfer|release_funds|code_exec|admin|delete|external_email\.send/.test(body)) return 'critical';
  if (/high|export|send|payment|restricted|confidential/.test(body)) return 'high';
  if (/medium|approval|manager|dual|audit/.test(body)) return 'medium';
  return 'low';
}

function inferBlockRisk(block: AgenticBlock): PermissionGraphRiskLevel {
  if (block.kind === 'tool') return inferToolBlockRisk(block);
  if (block.kind === 'data_source') {
    const classification = stringField(block, 'classification');
    if (classification === 'restricted') return 'critical';
    if (classification === 'confidential') return 'high';
  }
  if (block.kind === 'action') return valueToRisk(stringField(block, 'risk'));
  return 'low';
}

function inferToolBlockRisk(block: AgenticBlock): PermissionGraphRiskLevel {
  const risk = stringField(block, 'risk');
  if (['critical', 'code_exec', 'financial', 'admin'].includes(risk ?? '')) return 'critical';
  if (['high', 'external_send', 'data_export', 'identity', 'write'].includes(risk ?? '')) return 'high';
  if (risk === 'medium') return 'medium';
  return 'low';
}

function inferToolNameRisk(tools: AgenticBlock[], name: string): PermissionGraphRiskLevel {
  const block = tools.find((tool) => tool.name === name);
  return block ? inferToolBlockRisk(block) : 'medium';
}

function inferActionNameRisk(actions: AgenticBlock[], name: string): PermissionGraphRiskLevel {
  const block = actions.find((action) => action.name === name);
  return block ? inferBlockRisk(block) : (/send|execute|release|delete|export|admin|payment|transfer|code/i.test(name) ? 'high' : 'medium');
}

function inferDataNameRisk(dataSources: AgenticBlock[], name: string): PermissionGraphRiskLevel {
  const block = dataSources.find((source) => source.name === name);
  return block ? inferBlockRisk(block) : 'medium';
}

function valueToRisk(value: string | undefined): PermissionGraphRiskLevel {
  if (value === 'critical') return 'critical';
  if (value === 'high') return 'high';
  if (value === 'medium') return 'medium';
  return 'low';
}

function fieldArray(block: AgenticBlock, field: string): string[] {
  const value = block.fields[field] ?? block.fields[toCamel(field)];
  return Array.isArray(value) ? value.map((item) => String(item)) : [];
}

function stringField(block: AgenticBlock, field: string): string | undefined {
  const value = block.fields[field] ?? block.fields[toCamel(field)];
  if (typeof value === 'string') return value;
  if (typeof value === 'boolean' || typeof value === 'number') return String(value);
  return undefined;
}

function toCamel(value: string): string {
  return value.replace(/_([a-z])/g, (_, char: string) => char.toUpperCase());
}

function safeMermaidId(value: string): string {
  return value.replace(/[^a-zA-Z0-9_]/g, '_');
}

function escapeMermaid(value: string): string {
  return value.replace(/"/g, '\\"');
}

function escapeDot(value: string): string {
  return value.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, ' ');
}

function severityRank(level: PermissionGraphRiskLevel): number {
  return { low: 0, medium: 1, high: 2, critical: 3 }[level];
}
