export interface OidcAdapterContract {
  schemaVersion: 'aipc.oidc-adapter-contract.v1';
  providers: Array<'microsoft-entra' | 'okta' | 'auth0' | 'generic-oidc'>;
  requiredClaims: string[];
  roleClaimCandidates: string[];
  groupMapping: Record<string, string>;
  securityDefaults: string[];
  buyerIntegrationResponsibilities: string[];
}

export function buildOidcAdapterContract(): OidcAdapterContract {
  return {
    schemaVersion: 'aipc.oidc-adapter-contract.v1',
    providers: ['microsoft-entra', 'okta', 'auth0', 'generic-oidc'],
    requiredClaims: ['sub', 'iss', 'aud', 'exp', 'iat'],
    roleClaimCandidates: ['roles', 'groups', 'permissions', 'aipc_role'],
    groupMapping: {
      'AIPC-Admins': 'admin',
      'AIPC-Platform-Engineering': 'platform_engineer',
      'AIPC-CISO-Review': 'ciso',
      'AIPC-Legal-Compliance': 'legal_compliance',
      'AIPC-Buyer-Viewer': 'buyer_viewer',
      'AIPC-Auditor': 'auditor',
      'AIPC-Runtime-Service': 'runtime_service'
    },
    securityDefaults: [
      'Reject unsigned tokens.',
      'Reject tokens with expired exp or mismatched aud/iss.',
      'Map unknown users to no access, not buyer_viewer.',
      'Keep buyer_viewer read-only and redacted.'
    ],
    buyerIntegrationResponsibilities: [
      'Provide issuer URL, audience/client id and allowed groups.',
      'Approve role/group mapping during diligence integration.',
      'Run identity-provider audit outside AIPC source package.'
    ]
  };
}
