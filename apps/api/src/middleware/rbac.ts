import { ApiRole } from './auth';

export interface RbacDecision {
  allowed: boolean;
  reason: string;
  code?: 'AIPC_FORBIDDEN_BUYER_VIEWER' | 'AIPC_MUTATION_REQUIRES_OPERATOR' | 'AIPC_ROLE_ALLOWED';
}

const READ_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const MUTATION_PATHS = [/\/apply$/, /\/rollback$/, /\/suspend$/, /\/promote$/, /\/tests\/run$/, /\/attacks\/run$/, /\/attack-sim\/run$/];

export function authorizeRoute(role: ApiRole, method: string, path: string): RbacDecision {
  const normalizedMethod = method.toUpperCase();
  const isRead = READ_METHODS.has(normalizedMethod);
  const mutationPath = MUTATION_PATHS.some((pattern) => pattern.test(path));

  if ((role === 'buyer_viewer' || role === 'auditor' || role === 'legal_compliance' || role === 'ciso') && (!isRead || mutationPath)) {
    const safePost = path === '/v1/decide' || path === '/v1/mcp/tool-call' || path === '/v1/evidence/bundles' || path.includes('/compile') || path.includes('/validate') || path.includes('/blast-radius');
    if (!safePost || role === 'buyer_viewer' && mutationPath) {
      return {
        allowed: false,
        reason: `${role} cannot mutate policy state, apply plans, run destructive tests or inspect unredacted runtime payloads.`,
        code: role === 'buyer_viewer' ? 'AIPC_FORBIDDEN_BUYER_VIEWER' : 'AIPC_MUTATION_REQUIRES_OPERATOR'
      };
    }
  }

  return { allowed: true, reason: 'Role is allowed for this route.', code: 'AIPC_ROLE_ALLOWED' };
}

export function isBuyerSafeRole(role: ApiRole): boolean {
  return role === 'buyer_viewer' || role === 'auditor' || role === 'legal_compliance' || role === 'ciso';
}
