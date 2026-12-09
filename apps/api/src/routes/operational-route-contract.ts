export interface OperationalRouteGroup {
  group: string;
  purpose: string;
  endpoints: Array<{
    method: 'GET' | 'POST';
    path: string;
    role: 'read' | 'safe-evaluate' | 'operator-mutation';
    returns: string;
  }>;
}

export function routeGroup(group: string, purpose: string, endpoints: OperationalRouteGroup['endpoints']): OperationalRouteGroup {
  return { group, purpose, endpoints };
}
