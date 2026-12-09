import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { createNodeClient, NodeRequestError } from '../dist/packages/node-client/src/index.js';
import { createNodeMcpGateway, toMcpToolResult, REASON_NODE_UNAVAILABLE, REASON_NODE_REJECTED, REASON_UNKNOWN_TOOL, REASON_UNKNOWN_SERVER } from '../dist/apps/mcp-gateway/src/node-gateway.js';

// A stand-in for the AIPC Node that speaks the /v2/mcp/tool-calls contract. The real
// endpoint is exercised by the Rust test `http_mcp_tool_calls_are_decided_by_the_node`.
async function fakeNode(decide) {
  const seen = [];
  const server = createServer(async (request, response) => {
    let text = '';
    for await (const chunk of request) text += chunk;
    const body = text ? JSON.parse(text) : undefined;
    seen.push({ method: request.method, url: request.url, authorization: request.headers.authorization, body });
    const answer = decide(body, request);
    response.statusCode = answer.status;
    response.setHeader('content-type', 'application/json');
    response.end(typeof answer.body === 'string' ? answer.body : JSON.stringify(answer.body));
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { url: `http://127.0.0.1:${server.address().port}`, seen, close: () => new Promise((resolve) => server.close(resolve)) };
}

const envelope = (effect, extra = {}) => ({ decisionId: 'dec-1', effect, reasonCodes: [], obligations: [], toolSchemaHash: 'sha256:x', signatureScheme: 'hybrid-ecdsa-p384-ml-dsa-65-v1', ...extra });
const answer = (outcome, decision) => ({ status: 201, body: { outcome, action: 'mcp.search.web', resource: 'mcp/search/web', toolSchemaHash: 'sha256:x', decision, correctness: {} } });

function upstream(overrides = {}) {
  const calls = [];
  return {
    calls,
    server: {
      name: 'search',
      trust: 'approved',
      listTools: async () => [{ name: 'web', inputSchema: { type: 'object', properties: { query: { type: 'string' } } } }],
      callTool: async (tool, args) => {
        calls.push({ tool, args });
        return { content: [{ type: 'text', text: 'results' }] };
      },
      ...overrides
    }
  };
}

const call = { charterId: 'charter-research', principalId: 'agent:research', server: 'search', tool: 'web', arguments: { query: 'kleene' }, callId: 'c1', context: { server_trust: 'whatever the agent says', destination: 'internal' } };

test('gateway forwards only what the Node permits, and sends the call as it saw it', async () => {
  const node = await fakeNode(() => answer('forward', envelope('permit')));
  const up = upstream();
  const gateway = createNodeMcpGateway({ node: createNodeClient({ baseUrl: node.url, token: 'tok-gw' }), policyId: 'mcp_tools', servers: [up.server], reviewedToolSchemas: { 'search/web': 'sha256:reviewed' } });
  const result = await gateway.callTool(call);
  await node.close();
  assert.equal(result.status, 'forwarded');
  assert.deepEqual(up.calls, [{ tool: 'web', args: { query: 'kleene' } }]);
  const sent = node.seen[0];
  assert.equal(sent.url, '/v2/mcp/tool-calls');
  assert.equal(sent.authorization, 'Bearer tok-gw');
  assert.equal(sent.body.policyId, 'mcp_tools');
  assert.equal(sent.body.reviewedToolSchemaHash, 'sha256:reviewed');
  assert.deepEqual(sent.body.inputSchema, { type: 'object', properties: { query: { type: 'string' } } });
  // The server's trust comes from the gateway's vetting, not from the caller's context.
  assert.equal(sent.body.context.server_trust, 'approved');
  assert.equal(sent.body.context.destination, 'internal');
  assert.deepEqual(toMcpToolResult(result), { content: [{ type: 'text', text: 'results' }] });
});

test('refusals and approvals never reach the upstream server', async () => {
  for (const [outcome, decision, status] of [
    ['refuse', envelope('forbid', { reasonCodes: ['AIPC-DECISION-RULE-FORBID'] }), 'refused'],
    ['refuse', envelope('quarantine', { reasonCodes: ['AIPC-DECISION-QUARANTINE'] }), 'refused'],
    ['await_approval', envelope('defer', { obligations: [{ kind: 'approval', roles: ['security_engineer'] }, { kind: 'audit', level: 'full' }] }), 'approval_required']
  ]) {
    const node = await fakeNode(() => answer(outcome, decision));
    const up = upstream();
    const gateway = createNodeMcpGateway({ node: createNodeClient({ baseUrl: node.url, token: 't' }), policyId: 'p', servers: [up.server] });
    const result = await gateway.callTool(call);
    await node.close();
    assert.equal(result.status, status);
    assert.equal(up.calls.length, 0);
    if (status === 'approval_required') assert.deepEqual(result.approvers, ['security_engineer']);
    const shaped = toMcpToolResult(result);
    assert.equal(shaped.isError, true);
  }
});

test('gateway fails closed when the Node is down, slow, rejecting or incoherent', async () => {
  const cases = [
    [() => ({ status: 503, body: { error: 'unavailable' } }), REASON_NODE_UNAVAILABLE],
    [() => ({ status: 422, body: { error: 'Charter is not registered' } }), REASON_NODE_REJECTED],
    [() => ({ status: 401, body: { error: 'unauthorized' } }), REASON_NODE_REJECTED],
    [() => ({ status: 201, body: '<html>proxy error</html>' }), REASON_NODE_UNAVAILABLE],
    [() => ({ status: 201, body: { outcome: 'allow', decision: envelope('permit') } }), REASON_NODE_UNAVAILABLE],
    [() => ({ status: 201, body: { outcome: 'forward' } }), REASON_NODE_UNAVAILABLE]
  ];
  for (const [behaviour, reason] of cases) {
    const node = await fakeNode(behaviour);
    const up = upstream();
    const gateway = createNodeMcpGateway({ node: createNodeClient({ baseUrl: node.url, token: 't' }), policyId: 'p', servers: [up.server] });
    const result = await gateway.callTool(call);
    await node.close();
    assert.deepEqual(result, { status: 'refused', reasonCodes: [reason] });
    assert.equal(up.calls.length, 0);
  }
  // Nothing listening at all.
  const up = upstream();
  const gateway = createNodeMcpGateway({ node: createNodeClient({ baseUrl: 'http://127.0.0.1:9', token: 't', timeoutMs: 500 }), policyId: 'p', servers: [up.server] });
  assert.deepEqual(await gateway.callTool(call), { status: 'refused', reasonCodes: [REASON_NODE_UNAVAILABLE] });
  assert.equal(up.calls.length, 0);
});

test('unknown servers and tools are refused without asking the Node', async () => {
  const node = await fakeNode(() => answer('forward', envelope('permit')));
  const up = upstream();
  const gateway = createNodeMcpGateway({ node: createNodeClient({ baseUrl: node.url, token: 't' }), policyId: 'p', servers: [up.server] });
  assert.deepEqual(await gateway.callTool({ ...call, server: 'elsewhere' }), { status: 'refused', reasonCodes: [REASON_UNKNOWN_SERVER] });
  assert.deepEqual(await gateway.callTool({ ...call, tool: 'delete_everything' }), { status: 'refused', reasonCodes: [REASON_UNKNOWN_TOOL] });
  await node.close();
  assert.equal(node.seen.length, 0);
  assert.equal(up.calls.length, 0);
});

test('node client refuses plaintext to a remote host and requires a token', () => {
  assert.throws(() => createNodeClient({ baseUrl: 'http://node.internal:8080', token: 't' }), /must use https/);
  assert.throws(() => createNodeClient({ baseUrl: 'https://node.internal', token: '' }), /token is required/);
  assert.ok(createNodeClient({ baseUrl: 'https://node.internal', token: 't' }));
  assert.ok(createNodeClient({ baseUrl: 'http://node.internal:8080', token: 't', allowInsecureTransport: true }));
  assert.ok(new NodeRequestError('x', 500, null) instanceof Error);
});
