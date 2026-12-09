import { policiesRouteGroup } from './policies';
import { planRouteGroup } from './plan';
import { applyRouteGroup } from './apply';
import { driftRouteGroup } from './drift';
import { rollbackRouteGroup } from './rollback';
import { decisionsRouteGroup } from './decisions';
import { mcpRouteGroup } from './mcp';
import { evidenceRouteGroup } from './evidence';
import { ledgerRouteGroup } from './ledger';
import { testsRouteGroup } from './tests';

export const operationalRouteGroups = [policiesRouteGroup, planRouteGroup, applyRouteGroup, driftRouteGroup, rollbackRouteGroup, decisionsRouteGroup, mcpRouteGroup, evidenceRouteGroup, ledgerRouteGroup, testsRouteGroup];
