import { RbacRole } from '../../../../packages/security/src';

export interface RbacDecision {
  schemaVersion: 'aipc.rbac-decision.v1';
  allowed: boolean;
  action: string;
  roles: string[];
  matchedRole?: string;
  reason: string;
}

export function evaluateRbacAction(action: string, subjectRoles: string[], matrix: RbacRole[]): RbacDecision {
  for (const role of matrix) {
    if (!subjectRoles.includes(role.role)) continue;
    if (role.deniedActions.includes(action) || role.deniedActions.includes('*')) {
      return { schemaVersion: 'aipc.rbac-decision.v1', allowed: false, action, roles: subjectRoles, matchedRole: role.role, reason: `Denied by ${role.role}.` };
    }
    if (role.allowedActions.includes('*') || role.allowedActions.includes(action)) {
      return { schemaVersion: 'aipc.rbac-decision.v1', allowed: true, action, roles: subjectRoles, matchedRole: role.role, reason: `Allowed by ${role.role}.` };
    }
    const prefix = action.split(':').slice(0, 2).join(':');
    if (role.allowedActions.some((candidate) => candidate.endsWith(':*') && prefix.startsWith(candidate.slice(0, -2)))) {
      return { schemaVersion: 'aipc.rbac-decision.v1', allowed: true, action, roles: subjectRoles, matchedRole: role.role, reason: `Allowed by wildcard prefix on ${role.role}.` };
    }
  }
  return { schemaVersion: 'aipc.rbac-decision.v1', allowed: false, action, roles: subjectRoles, reason: 'No assigned role allows this action.' };
}
