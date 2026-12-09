import { routeGroup } from './operational-route-contract';
export const planRouteGroup = routeGroup('plan', 'Read-only policy lifecycle plan creation and comparison.', [
  { method: 'POST', path: '/v1/policies/:name/plan', role: 'safe-evaluate', returns: 'PlanReviewResponse' }
]);
