import { routeGroup } from './operational-route-contract';
export const testsRouteGroup = routeGroup('tests', 'Policy tests and adversarial attack simulation surfaces.', [
  { method: 'POST', path: '/v1/tests/run', role: 'safe-evaluate', returns: 'PolicyTestRun' },
  { method: 'POST', path: '/v1/attack-sim/run', role: 'safe-evaluate', returns: 'AttackSimulationReport' }
]);
