import { routeGroup } from './operational-route-contract';
export const driftRouteGroup = routeGroup('drift', 'Drift report surfaces for source/runtime artifact mismatch review.', [
  { method: 'POST', path: '/v1/policies/:name/drift', role: 'safe-evaluate', returns: 'DriftReport' }
]);
