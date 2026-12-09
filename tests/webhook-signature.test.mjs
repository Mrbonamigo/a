import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { compilePolicySource } from '../dist/packages/compiler/src/index.js';
import { createPdpRuntime } from '../dist/packages/pdp/src/index.js';
import { buildWebhookAdapterContract, evaluateWebhookWithPdp, signAipcWebhook, verifyWebhookSignature, verifyWebhookSignatureDetailed } from '../dist/packages/webhook-adapter/src/index.js';
import { buildWebhookAdapterDemoRequest } from '../dist/packages/webhook-adapter/src/server.js';

const NOW = 1_800_000_000;
const SECRET = 'whsec_test_0123456789abcdef0123456789';
const hmac = (secret, content) => createHmac('sha256', secret).update(content).digest('hex');

test('webhook default scheme is real HMAC-SHA256 over timestamp and body, not a secret-prefixed hash', () => {
  const body = JSON.stringify({ action: 'deploy' });
  const signature = signAipcWebhook(SECRET, NOW, body);
  assert.equal(signature, hmac(SECRET, `${NOW}.${body}`));
  const legacySecretPrefixHash = createHash('sha256').update(`${SECRET}:${body}`).digest('hex');
  assert.notEqual(signature, legacySecretPrefixHash);
  const event = { provider: 'generic', eventType: 'x', payload: {}, rawBody: body, secret: SECRET, signature: `sha256=${signature}`, timestamp: NOW, nowEpochSeconds: NOW };
  assert.deepEqual(verifyWebhookSignatureDetailed(event), { verified: true, scheme: 'aipc-hmac-sha256-v2', reason: 'verified' });
});

test('webhook default scheme rejects tampering, replay outside the window, and missing timestamps', () => {
  const body = JSON.stringify({ action: 'deploy' });
  const signature = signAipcWebhook(SECRET, NOW, body);
  const base = { provider: 'generic', eventType: 'x', payload: {}, rawBody: body, secret: SECRET, signature, timestamp: NOW, nowEpochSeconds: NOW };
  assert.equal(verifyWebhookSignatureDetailed({ ...base, rawBody: body.replace('deploy', 'delete') }).reason, 'signature_mismatch');
  assert.equal(verifyWebhookSignatureDetailed({ ...base, timestamp: NOW + 1 }).reason, 'signature_mismatch');
  assert.equal(verifyWebhookSignatureDetailed({ ...base, nowEpochSeconds: NOW + 301 }).reason, 'timestamp_outside_tolerance');
  assert.equal(verifyWebhookSignatureDetailed({ ...base, nowEpochSeconds: NOW + 300 }).reason, 'verified');
  assert.equal(verifyWebhookSignatureDetailed({ ...base, timestamp: undefined }).reason, 'missing_timestamp');
  assert.equal(verifyWebhookSignatureDetailed({ ...base, signature: 'zz' + signature.slice(2) }).reason, 'signature_mismatch');
  assert.equal(verifyWebhookSignatureDetailed({ ...base, signature: undefined }).reason, 'missing_signature');
  assert.equal(verifyWebhookSignature({ ...base, secret: undefined }), 'not_configured');
});

test('webhook default scheme reads signature and timestamp from headers case-insensitively', () => {
  const body = '{"a":1}';
  const event = {
    provider: 'custom-agent-runtime', eventType: 'x', payload: { a: 1 }, secret: SECRET, nowEpochSeconds: NOW,
    headers: { 'X-AIPC-Signature': `sha256=${signAipcWebhook(SECRET, NOW, body)}`, 'X-Aipc-Timestamp': String(NOW) }
  };
  assert.equal(verifyWebhookSignature(event), true);
});

test('GitHub scheme verifies the published X-Hub-Signature-256 test vector over the raw body', () => {
  const event = {
    provider: 'github', eventType: 'push', payload: {}, secret: "It's a Secret to Everybody", rawBody: 'Hello, World!',
    headers: { 'X-Hub-Signature-256': 'sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17' }
  };
  assert.equal(verifyWebhookSignatureDetailed(event).reason, 'verified');
  assert.equal(verifyWebhookSignatureDetailed({ ...event, rawBody: 'Hello, World?' }).reason, 'signature_mismatch');
  assert.equal(verifyWebhookSignatureDetailed({ ...event, rawBody: undefined }).reason, 'missing_raw_body');
});

test('Stripe scheme verifies t/v1 headers, accepts rotated v1 candidates, and enforces tolerance', () => {
  const body = '{"id":"evt_1"}';
  const good = hmac(SECRET, `${NOW}.${body}`);
  const base = { provider: 'stripe', eventType: 'charge.succeeded', payload: {}, secret: SECRET, rawBody: body, nowEpochSeconds: NOW };
  assert.equal(verifyWebhookSignatureDetailed({ ...base, headers: { 'Stripe-Signature': `t=${NOW},v1=${good}` } }).reason, 'verified');
  assert.equal(verifyWebhookSignatureDetailed({ ...base, headers: { 'Stripe-Signature': `t=${NOW},v1=${'0'.repeat(64)},v1=${good}` } }).reason, 'verified');
  assert.equal(verifyWebhookSignatureDetailed({ ...base, headers: { 'Stripe-Signature': `t=${NOW - 1000},v1=${hmac(SECRET, `${NOW - 1000}.${body}`)}` } }).reason, 'timestamp_outside_tolerance');
  assert.equal(verifyWebhookSignatureDetailed({ ...base, headers: { 'Stripe-Signature': `v1=${good}` } }).reason, 'missing_timestamp');
});

test('Slack scheme verifies v0 basestring with request timestamp', () => {
  const body = 'token=x&team_id=T1';
  const base = { provider: 'slack', eventType: 'event_callback', payload: {}, secret: SECRET, rawBody: body, nowEpochSeconds: NOW };
  const headers = { 'X-Slack-Signature': `v0=${hmac(SECRET, `v0:${NOW}:${body}`)}`, 'X-Slack-Request-Timestamp': String(NOW) };
  assert.equal(verifyWebhookSignatureDetailed({ ...base, headers }).reason, 'verified');
  assert.equal(verifyWebhookSignatureDetailed({ ...base, headers: { ...headers, 'X-Slack-Request-Timestamp': String(NOW - 1) } }).reason, 'signature_mismatch');
});

test('an invalid webhook signature forces a deny decision even when the policy would allow', async () => {
  const source = await readFile(new URL('../examples/agentic/mcp-tool-governance-v1.aipl', import.meta.url), 'utf8');
  const compiled = compilePolicySource(source, { sourceName: 'mcp-tool-governance-v1.aipl', stage: 'production' });
  assert.equal(compiled.ok, true);
  const runtime = createPdpRuntime(compiled.manifest, undefined, { stage: 'production', failMode: 'closed' });
  const demo = buildWebhookAdapterDemoRequest();
  const body = JSON.stringify(demo.payload);

  const unsigned = evaluateWebhookWithPdp(runtime, demo);
  assert.equal(unsigned.decision.finalEffect, 'allow');
  assert.equal(unsigned.signatureVerified, 'not_configured');

  const signed = evaluateWebhookWithPdp(runtime, { ...demo, secret: SECRET, rawBody: body, timestamp: NOW, nowEpochSeconds: NOW, signature: signAipcWebhook(SECRET, NOW, body) });
  assert.equal(signed.signatureVerified, true);
  assert.equal(signed.decision.finalEffect, 'allow');

  const forged = evaluateWebhookWithPdp(runtime, { ...demo, secret: SECRET, rawBody: body, timestamp: NOW, nowEpochSeconds: NOW, signature: signAipcWebhook('wrong-secret', NOW, body) });
  assert.equal(forged.signatureVerified, false);
  assert.equal(forged.decision.finalEffect, 'deny');
  assert.equal(forged.decision.allow, false);
  assert.equal(forged.decision.headers['x-aipc-deny-reason'], 'webhook_signature_signature_mismatch');
});

test('webhook contract advertises HMAC-SHA256 schemes per provider', () => {
  const contract = buildWebhookAdapterContract({ policyName: 'p', version: '1.0.0' });
  assert.equal(contract.signature.algorithm, 'hmac-sha256');
  assert.equal(contract.signature.defaultScheme.id, 'aipc-hmac-sha256-v2');
  assert.deepEqual(Object.keys(contract.signature.providerSchemes).sort(), ['github', 'slack', 'stripe']);
});
