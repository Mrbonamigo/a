import { routeGroup } from './operational-route-contract';
export const decisionsRouteGroup = routeGroup('decisions', 'PDP decision, trace and explanation API.', [
  { method: 'POST', path: '/v1/decide', role: 'safe-evaluate', returns: 'PdpDecisionEnvelope' }
]);
