import { createHash, createHmac, timingSafeEqual } from 'crypto';

export interface SignedApprovalToken {
  schemaVersion: 'aipc.approval-token.v1';
  approvalId: string;
  requiredApproval: string;
  approverId: string;
  approverRole: string;
  subjectActorId: string;
  action: string;
  resource: string;
  payloadSha256: string;
  issuedAtEpoch: number;
  expiresAtEpoch: number;
  nonce: string;
  alg: 'hmac-sha256-v1';
  keyId: string;
  signature: string;
}

export interface SignApprovalTokenInput {
  approvalId?: string;
  requiredApproval: string;
  approverId: string;
  approverRole: string;
  subjectActorId: string;
  action: string;
  resource: string;
  payload?: unknown;
  payloadSha256?: string;
  issuedAtEpoch?: number;
  ttlSeconds?: number;
  expiresAtEpoch?: number;
  nonce?: string;
  keyId?: string;
  secret: string;
}

export interface VerifyApprovalTokenContext {
  secret: string;
  requiredApproval?: string;
  subjectActorId: string;
  action: string;
  resource: string;
  payloadSha256?: string;
  nowEpochSeconds?: number;
}

export interface ApprovalTokenVerificationResult {
  valid: boolean;
  reason: string;
  token?: SignedApprovalToken;
}

export interface VerifyApprovalTokensResult {
  valid: boolean;
  reason: string;
  verifiedTokens: SignedApprovalToken[];
  verifiedRoles: string[];
  missingRoles: string[];
}

export function assertApprovalSecret(secret: string | undefined): void {
  if (!secret || secret.trim().length < 32 || /change-me|placeholder|dev-secret|local-dev-only/i.test(secret)) {
    throw new Error('Approval signing secret must be a non-placeholder 32+ character secret.');
  }
}

export function computeApprovalPayloadSha256(payload: unknown): string {
  return createHash('sha256').update(canonicalJson(payload ?? {})).digest('hex');
}

export function canonicalApprovalSigningMessage(token: Omit<SignedApprovalToken, 'signature'>): string {
  return [
    'aipc.approval-token.v1',
    `schemaVersion=${token.schemaVersion}`,
    `approvalId=${token.approvalId}`,
    `requiredApproval=${token.requiredApproval}`,
    `approverId=${token.approverId}`,
    `approverRole=${token.approverRole}`,
    `subjectActorId=${token.subjectActorId}`,
    `action=${token.action}`,
    `resource=${token.resource}`,
    `payloadSha256=${token.payloadSha256}`,
    `issuedAtEpoch=${token.issuedAtEpoch}`,
    `expiresAtEpoch=${token.expiresAtEpoch}`,
    `nonce=${token.nonce}`,
    `alg=${token.alg}`,
    `keyId=${token.keyId}`
  ].join('\n') + '\n';
}

export function signApprovalToken(input: SignApprovalTokenInput): SignedApprovalToken {
  assertApprovalSecret(input.secret);
  if (!input.approverId || !input.approverRole || !input.subjectActorId || !input.action || !input.resource || !input.requiredApproval) {
    throw new Error('Approval token requires approverId, approverRole, subjectActorId, requiredApproval, action, and resource.');
  }
  const issuedAtEpoch = input.issuedAtEpoch ?? Math.floor(Date.now() / 1000);
  const expiresAtEpoch = input.expiresAtEpoch ?? issuedAtEpoch + (input.ttlSeconds ?? 300);
  const payloadSha256 = input.payloadSha256 ?? computeApprovalPayloadSha256(input.payload ?? {});
  const nonce = input.nonce ?? createHash('sha256').update(`${input.approverId}:${input.subjectActorId}:${issuedAtEpoch}:${Math.random()}`).digest('hex').slice(0, 24);
  const unsigned: Omit<SignedApprovalToken, 'signature'> = {
    schemaVersion: 'aipc.approval-token.v1',
    approvalId: input.approvalId ?? `apr_${nonce.slice(0, 16)}`,
    requiredApproval: input.requiredApproval,
    approverId: input.approverId,
    approverRole: input.approverRole,
    subjectActorId: input.subjectActorId,
    action: input.action,
    resource: input.resource,
    payloadSha256,
    issuedAtEpoch,
    expiresAtEpoch,
    nonce,
    alg: 'hmac-sha256-v1',
    keyId: input.keyId ?? 'aipc-approval-k1'
  };
  const signature = createHmac('sha256', input.secret)
    .update(canonicalApprovalSigningMessage(unsigned))
    .digest('hex');
  return { ...unsigned, signature };
}

export function verifyApprovalToken(token: unknown, context: VerifyApprovalTokenContext): ApprovalTokenVerificationResult {
  try {
    assertApprovalSecret(context.secret);
  } catch {
    return { valid: false, reason: 'approval_secret_not_configured' };
  }
  if (!token || typeof token !== 'object' || Array.isArray(token)) {
    return { valid: false, reason: 'malformed_approval_token' };
  }
  const candidate = token as Partial<SignedApprovalToken>;
  if (candidate.schemaVersion !== 'aipc.approval-token.v1' || candidate.alg !== 'hmac-sha256-v1') {
    return { valid: false, reason: 'unsupported_approval_token_schema_or_alg' };
  }
  if (
    typeof candidate.approvalId !== 'string' || !candidate.approvalId ||
    typeof candidate.requiredApproval !== 'string' || !candidate.requiredApproval ||
    typeof candidate.approverId !== 'string' || !candidate.approverId ||
    typeof candidate.approverRole !== 'string' || !candidate.approverRole ||
    typeof candidate.subjectActorId !== 'string' || !candidate.subjectActorId ||
    typeof candidate.action !== 'string' || !candidate.action ||
    typeof candidate.resource !== 'string' || !candidate.resource ||
    typeof candidate.payloadSha256 !== 'string' || !candidate.payloadSha256 ||
    typeof candidate.issuedAtEpoch !== 'number' || !Number.isFinite(candidate.issuedAtEpoch) ||
    typeof candidate.expiresAtEpoch !== 'number' || !Number.isFinite(candidate.expiresAtEpoch) ||
    typeof candidate.nonce !== 'string' || !candidate.nonce ||
    typeof candidate.keyId !== 'string' || !candidate.keyId ||
    typeof candidate.signature !== 'string' || !/^[0-9a-f]{64}$/i.test(candidate.signature)
  ) {
    return { valid: false, reason: 'missing_or_invalid_approval_token_fields' };
  }

  const unsigned: Omit<SignedApprovalToken, 'signature'> = {
    schemaVersion: candidate.schemaVersion,
    approvalId: candidate.approvalId,
    requiredApproval: candidate.requiredApproval,
    approverId: candidate.approverId,
    approverRole: candidate.approverRole,
    subjectActorId: candidate.subjectActorId,
    action: candidate.action,
    resource: candidate.resource,
    payloadSha256: candidate.payloadSha256,
    issuedAtEpoch: candidate.issuedAtEpoch,
    expiresAtEpoch: candidate.expiresAtEpoch,
    nonce: candidate.nonce,
    alg: candidate.alg,
    keyId: candidate.keyId
  };

  const expectedSignature = createHmac('sha256', context.secret)
    .update(canonicalApprovalSigningMessage(unsigned))
    .digest('hex');

  const left = Buffer.from(candidate.signature.toLowerCase(), 'utf8');
  const right = Buffer.from(expectedSignature, 'utf8');
  if (left.length !== right.length || !timingSafeEqual(left, right)) {
    return { valid: false, reason: 'approval_signature_mismatch' };
  }

  const now = context.nowEpochSeconds ?? Math.floor(Date.now() / 1000);
  if (candidate.expiresAtEpoch <= candidate.issuedAtEpoch || candidate.issuedAtEpoch > now + 60 || now >= candidate.expiresAtEpoch) {
    return { valid: false, reason: 'approval_token_expired_or_not_yet_valid' };
  }

  if (!context.subjectActorId || candidate.subjectActorId !== context.subjectActorId) {
    return { valid: false, reason: 'approval_subject_actor_mismatch' };
  }

  if (candidate.approverId === context.subjectActorId) {
    return { valid: false, reason: 'self_approval_forbidden' };
  }

  if (candidate.action !== context.action || candidate.resource !== context.resource) {
    return { valid: false, reason: 'approval_action_or_resource_mismatch' };
  }

  if (context.payloadSha256 && candidate.payloadSha256 !== context.payloadSha256) {
    return { valid: false, reason: 'approval_payload_hash_mismatch' };
  }

  if (
    context.requiredApproval &&
    candidate.approverRole !== context.requiredApproval
  ) {
    return { valid: false, reason: 'approval_role_mismatch' };
  }

  return { valid: true, reason: 'verified', token: candidate as SignedApprovalToken };
}

export function verifyApprovalTokens(
  tokens: unknown,
  context: Omit<VerifyApprovalTokenContext, 'requiredApproval'> & { requiredApprovals: string[] }
): VerifyApprovalTokensResult {
  try {
    assertApprovalSecret(context.secret);
  } catch {
    return {
      valid: false,
      reason: 'approval_secret_not_configured',
      verifiedTokens: [],
      verifiedRoles: [],
      missingRoles: [...context.requiredApprovals]
    };
  }

  const required = [...new Set(context.requiredApprovals.filter(Boolean))];
  if (required.length === 0) {
    return {
      valid: false,
      reason: 'no_required_approval_roles_specified',
      verifiedTokens: [],
      verifiedRoles: [],
      missingRoles: []
    };
  }

  if (!Array.isArray(tokens) || tokens.length === 0) {
    return {
      valid: false,
      reason: 'missing_signed_approval_tokens',
      verifiedTokens: [],
      verifiedRoles: [],
      missingRoles: required
    };
  }

  const candidateResults: SignedApprovalToken[] = [];
  let firstFailureReason = 'approval_requirements_not_satisfied';

  for (const token of tokens) {
    const verified = verifyApprovalToken(token, {
      secret: context.secret,
      subjectActorId: context.subjectActorId,
      action: context.action,
      resource: context.resource,
      payloadSha256: context.payloadSha256,
      nowEpochSeconds: context.nowEpochSeconds
    });
    if (verified.valid && verified.token) {
      candidateResults.push(verified.token);
    } else if (firstFailureReason === 'approval_requirements_not_satisfied') {
      firstFailureReason = verified.reason;
    }
  }

  const matchedTokens: SignedApprovalToken[] = [];
  const verifiedRoles: string[] = [];
  const missingRoles: string[] = [];
  const usedApproverIds = new Set<string>();

  for (const req of required) {
    const match = candidateResults.find(
      (token) =>
        token.approverRole === req &&
        (required.length === 1 || !usedApproverIds.has(token.approverId))
    );
    if (match) {
      usedApproverIds.add(match.approverId);
      matchedTokens.push(match);
      verifiedRoles.push(req);
    } else {
      missingRoles.push(req);
    }
  }

  if (missingRoles.length > 0) {
    const nonDistinct = required.length > 1 && candidateResults.length > 0 && missingRoles.length > 0;
    return {
      valid: false,
      reason: nonDistinct && firstFailureReason === 'approval_requirements_not_satisfied'
        ? 'dual_control_requires_distinct_approvers'
        : firstFailureReason,
      verifiedTokens: matchedTokens,
      verifiedRoles,
      missingRoles
    };
  }

  return {
    valid: true,
    reason: 'verified',
    verifiedTokens: matchedTokens,
    verifiedRoles,
    missingRoles: []
  };
}

function canonicalJson(value: unknown): string {
  return JSON.stringify(canonicalizeValue(value));
}

function canonicalizeValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(canonicalizeValue);
  }
  if (value && typeof value === 'object') {
    const source = value as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(source).sort()) {
      if (source[key] !== undefined) {
        out[key] = canonicalizeValue(source[key]);
      }
    }
    return out;
  }
  return value;
}
