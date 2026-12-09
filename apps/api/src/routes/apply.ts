import { routeGroup } from './operational-route-contract';
export const applyRouteGroup = routeGroup('apply', 'Operator-only plan application route reserved for durable state profile.', [
  { method: 'POST', path: '/v1/plans/:id/apply', role: 'operator-mutation', returns: 'ApplyResponse' }
]);
