import { routeGroup } from './operational-route-contract';
export const evidenceRouteGroup = routeGroup('evidence', 'Persona export and buyer evidence bundle generation.', [
  { method: 'POST', path: '/v1/evidence/bundles', role: 'safe-evaluate', returns: 'EvidenceRoomBundle' }
]);
