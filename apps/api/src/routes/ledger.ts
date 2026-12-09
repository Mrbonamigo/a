import { routeGroup } from './operational-route-contract';
export const ledgerRouteGroup = routeGroup('ledger', 'Ledger verification and checkpoint surfaces for proof review.', [
  { method: 'GET', path: '/v1/ledger/checkpoints', role: 'read', returns: 'LedgerCheckpointList' },
  { method: 'POST', path: '/v1/ledger/verify', role: 'safe-evaluate', returns: 'LedgerVerification' }
]);
