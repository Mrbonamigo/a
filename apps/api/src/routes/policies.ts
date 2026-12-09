import { routeGroup } from './operational-route-contract';
export const policiesRouteGroup = routeGroup('policies', 'Policy list, read, validate and compile operations.', [
  { method: 'GET', path: '/v1/policies', role: 'read', returns: 'PolicyListResponse' },
  { method: 'GET', path: '/v1/policies/:name', role: 'read', returns: 'PolicyDetailResponse' },
  { method: 'POST', path: '/v1/policies/:name/validate', role: 'safe-evaluate', returns: 'PolicyValidationResponse' },
  { method: 'POST', path: '/v1/policies/:name/compile', role: 'safe-evaluate', returns: 'PolicyCompileResponse' }
]);
