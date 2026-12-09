import { buildCommandCenterApiRoutes, CommandCenterApiRoute } from '../../../../packages/ui-command-center/src';

export interface RouteCatalogResponse {
  schemaVersion: 'aipc.api-route-catalog.v1';
  routes: CommandCenterApiRoute[];
}

export function buildRouteCatalogResponse(): RouteCatalogResponse {
  return {
    schemaVersion: 'aipc.api-route-catalog.v1',
    routes: buildCommandCenterApiRoutes()
  };
}
