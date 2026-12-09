import { routeGroup } from './operational-route-contract';
export const rollbackRouteGroup = routeGroup('rollback', 'Operator-only rollback route reserved for durable state profile.', [
  { method: 'POST', path: '/v1/policies/:name/rollback', role: 'operator-mutation', returns: 'RollbackResponse' }
]);
