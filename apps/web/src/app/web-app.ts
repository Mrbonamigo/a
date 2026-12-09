import { CommandCenterModel } from '../../../../packages/ui-command-center/src';
import { AppRouteViewModel, AipcPersonaMode, buildAppRoute } from './route-contract';

export interface CommandCenterWebAppBundle {
  schemaVersion: 'aipc.command-center-web-app.v1';
  generatedAt: string;
  appKind: 'buyer-grade-static-control-center';
  policyName: string;
  policyVersion: string;
  routes: AppRouteViewModel[];
  personaModes: Array<{
    id: AipcPersonaMode;
    label: string;
    purpose: string;
    defaultRoute: string;
    canMutateState: boolean;
  }>;
  apiBinding: {
    basePath: '/v1';
    primaryEndpoints: string[];
    fallback: 'documented-demo-artifacts';
  };
  buyerSafetyReport: {
    buyerVisibleRoutes: number;
    mutationRoutesHidden: number;
    redactionDefault: 'buyer-safe';
    notes: string[];
  };
}

export function buildCommandCenterWebAppBundle(model: CommandCenterModel): CommandCenterWebAppBundle {
  const routes = model.screens.map(buildAppRoute);
  const mutationHidden = routes.filter((route) => !route.buyerModeSafe).length;
  return {
    schemaVersion: 'aipc.command-center-web-app.v1',
    generatedAt: model.generatedAt,
    appKind: 'buyer-grade-static-control-center',
    policyName: model.policy.policyName,
    policyVersion: model.policy.policyVersion,
    routes,
    personaModes: [
      { id: 'ciso', label: 'CISO', purpose: 'Review risky agent paths, MCP tool-call controls, security posture and evidence exports.', defaultRoute: '/agent-graph', canMutateState: false },
      { id: 'platform_engineering', label: 'Platform Engineering', purpose: 'Inspect AIPL compile, plan/apply safety, runtime surfaces and API contracts.', defaultRoute: '/policy-studio', canMutateState: true },
      { id: 'legal_compliance', label: 'Legal / Compliance', purpose: 'Review mappings, limitation language, redaction and proof packets.', defaultRoute: '/compliance', canMutateState: false },
      { id: 'buyer_viewer', label: 'Buyer Viewer', purpose: 'Click through value proof without raw secrets, prompts or state mutation.', defaultRoute: '/evidence-room', canMutateState: false },
      { id: 'founder_internal', label: 'Internal Reviewer', purpose: 'Run full demo, validate release readiness and inspect non-public artifacts.', defaultRoute: '/', canMutateState: true }
    ],
    apiBinding: {
      basePath: '/v1',
      primaryEndpoints: model.apiRoutes.map((route) => `${route.method} ${route.path}`),
      fallback: 'documented-demo-artifacts'
    },
    buyerSafetyReport: {
      buyerVisibleRoutes: routes.filter((route) => route.buyerModeSafe).length,
      mutationRoutesHidden: mutationHidden,
      redactionDefault: 'buyer-safe',
      notes: [
        'Buyer Viewer mode hides mutation actions and sensitive payload surfaces by contract.',
        'Each route declares whether it binds through API or demo artifact adapters.',
        'Screens use empty/error/loading states that explain the next review action.'
      ]
    }
  };
}

export function renderCommandCenterWebAppHtml(model: CommandCenterModel, bundle = buildCommandCenterWebAppBundle(model)): string {
  const appJson = escapeHtml(JSON.stringify({ model, bundle }));
  const personaButtons = bundle.personaModes.map((persona) => `<button class="persona" data-persona="${persona.id}" data-route="${escapeHtml(persona.defaultRoute)}"><strong>${escapeHtml(persona.label)}</strong><span>${escapeHtml(persona.purpose)}</span></button>`).join('\n');
  const routeButtons = bundle.routes.map((route) => `<button class="route ${route.buyerModeSafe ? 'safe' : 'guarded'}" data-route="${escapeHtml(route.route)}" data-screen="${route.id}"><span>${escapeHtml(route.route)}</span><strong>${escapeHtml(route.title)}</strong></button>`).join('\n');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>AIPC Command Center App — ${escapeHtml(model.policy.policyName)}</title>
  <style>
    :root { color-scheme: dark; --bg:#060712; --panel:rgba(255,255,255,.075); --panel2:rgba(255,255,255,.045); --line:rgba(255,255,255,.14); --ink:#f8fbff; --muted:#a9b3c8; --cyan:#8be9ff; --violet:#c7a4ff; --green:#9ef7c7; --amber:#ffd38a; --red:#ff8fa3; }
    * { box-sizing:border-box; }
    body { margin:0; font-family:Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color:var(--ink); background:radial-gradient(circle at 10% 0, rgba(139,233,255,.2), transparent 30%), radial-gradient(circle at 90% 5%, rgba(199,164,255,.2), transparent 34%), linear-gradient(180deg, #070914, #0e1328); }
    .app { min-height:100vh; display:grid; grid-template-columns: 292px minmax(0,1fr); }
    aside { border-right:1px solid var(--line); background:rgba(0,0,0,.22); padding:22px; position:sticky; top:0; height:100vh; overflow:auto; }
    .brand { display:flex; align-items:center; gap:12px; font-weight:900; letter-spacing:.08em; }
    .orb { width:34px; height:34px; border-radius:50%; background:conic-gradient(from 130deg, var(--cyan), var(--violet), var(--green), var(--cyan)); box-shadow:0 0 38px rgba(139,233,255,.25); }
    .route, .persona { width:100%; text-align:left; border:1px solid var(--line); background:var(--panel2); color:var(--ink); border-radius:18px; padding:13px; margin-top:10px; cursor:pointer; }
    .route:hover, .persona:hover, .active { border-color:rgba(139,233,255,.58); background:rgba(139,233,255,.08); }
    .route span, .persona span, .eyebrow, small { color:var(--muted); display:block; font-size:12px; }
    .safe strong:after { content:' buyer-safe'; margin-left:8px; color:var(--green); font-size:10px; text-transform:uppercase; }
    .guarded strong:after { content:' guarded'; margin-left:8px; color:var(--amber); font-size:10px; text-transform:uppercase; }
    main { padding:28px; }
    .hero, .panel { border:1px solid var(--line); background:linear-gradient(135deg, rgba(255,255,255,.10), rgba(255,255,255,.035)); border-radius:30px; padding:26px; box-shadow:0 24px 90px rgba(0,0,0,.24); }
    .hero { display:grid; grid-template-columns:minmax(0,1.3fr) minmax(280px,.7fr); gap:18px; align-items:stretch; }
    h1 { font-size:clamp(34px, 5vw, 68px); line-height:.92; margin:12px 0 16px; }
    h2 { margin:0 0 12px; }
    p { color:var(--muted); line-height:1.62; }
    .metrics, .cards { display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:14px; margin-top:18px; }
    .metric, .card { border:1px solid var(--line); background:var(--panel); border-radius:22px; padding:18px; }
    .metric strong { display:block; font-size:30px; margin:8px 0; }
    .screen-body { display:grid; grid-template-columns: minmax(0,1fr) 360px; gap:18px; margin-top:18px; }
    .actions button { border:1px solid var(--line); color:var(--ink); background:rgba(255,255,255,.07); padding:10px 12px; border-radius:14px; margin:5px 6px 5px 0; }
    pre { white-space:pre-wrap; color:#dbe7ff; background:rgba(0,0,0,.28); border:1px solid var(--line); padding:16px; border-radius:18px; max-height:360px; overflow:auto; }
    .status { display:flex; gap:10px; flex-wrap:wrap; margin-top:10px; }
    .pill { border:1px solid var(--line); border-radius:999px; padding:8px 11px; color:var(--muted); }
    .good { border-color:rgba(158,247,199,.38); } .warning { border-color:rgba(255,211,138,.42); } .danger { border-color:rgba(255,143,163,.5); }
    @media (max-width:1000px){ .app { grid-template-columns:1fr; } aside{position:relative;height:auto;} .hero,.screen-body,.metrics,.cards{grid-template-columns:1fr;} }
  </style>
</head>
<body>
  <script id="aipc-app-data" type="application/json">${appJson}</script>
  <div class="app">
    <aside>
      <div class="brand"><div class="orb"></div><span>AIPC<br/>COMMAND CENTER</span></div>
      <p>${escapeHtml(model.policy.policyName)} • ${escapeHtml(model.policy.policyVersion)} • ${escapeHtml(model.policy.stage)}</p>
      <div class="eyebrow">Persona mode</div>
      ${personaButtons}
      <div class="eyebrow" style="margin-top:22px">Screens</div>
      ${routeButtons}
    </aside>
    <main>
      <section class="hero">
        <div>
          <div class="eyebrow">Agent Governance Control Plane</div>
          <h1>${escapeHtml(model.policy.headline)}</h1>
          <p>${escapeHtml(model.posture.summary)}</p>
          <div class="status"><span class="pill">Risk: ${escapeHtml(model.posture.riskLevel)}</span><span class="pill">Evidence: ${escapeHtml(model.posture.evidenceReadiness)}</span><span class="pill">Compliance: ${escapeHtml(model.posture.compliancePosture)}</span></div>
        </div>
        <div class="panel"><h2>Buyer safety</h2><p>${escapeHtml(bundle.buyerSafetyReport.buyerVisibleRoutes)} buyer-safe routes. ${escapeHtml(bundle.buyerSafetyReport.mutationRoutesHidden)} guarded mutation surfaces hidden in Buyer Viewer mode.</p><small>Redaction default: ${escapeHtml(bundle.buyerSafetyReport.redactionDefault)}</small></div>
      </section>
      <section class="metrics" id="metrics"></section>
      <section class="screen-body"><article class="panel" id="screen"></article><article class="panel"><h2>API binding</h2><pre id="api"></pre></article></section>
    </main>
  </div>
  <script>
    const data = JSON.parse(document.getElementById('aipc-app-data').textContent);
    const metrics = document.getElementById('metrics');
    const screen = document.getElementById('screen');
    const api = document.getElementById('api');
    const current = { persona: 'buyer_viewer', route: '/' };
    function esc(value){ return String(value).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
    function renderMetrics(){ metrics.innerHTML = data.model.metrics.map(m => '<article class="metric '+m.tone+'"><small>'+esc(m.label)+'</small><strong>'+esc(m.value)+'</strong><p>'+esc(m.meaning)+'</p></article>').join(''); }
    function renderRoute(routePath){
      current.route = routePath;
      const route = data.bundle.routes.find(r => r.route === routePath) || data.bundle.routes[0];
      const sensitiveHidden = current.persona === 'buyer_viewer' && !route.buyerModeSafe;
      const actions = sensitiveHidden ? ['Open buyer-safe explanation', 'Request redacted export'] : route.safeDemoActions.concat(route.safeDemoActions.length ? [] : ['Open evidence explanation']);
      screen.innerHTML = '<div class="eyebrow">'+esc(route.id)+' • '+esc(route.dataBinding)+'</div><h2>'+esc(route.title)+'</h2><p>'+esc(route.proves)+'</p><h3>Safe demo actions</h3><div class="actions">'+actions.map(a => '<button>'+esc(a)+'</button>').join('')+'</div><h3>Empty state</h3><p>'+esc(route.emptyState)+'</p><h3>Buyer mode guard</h3><p>'+esc(sensitiveHidden ? 'Sensitive controls are hidden for Buyer Viewer. This is expected and prevents accidental mutation or raw payload exposure.' : 'This screen is available in the current persona mode.')+'</p>';
      api.textContent = JSON.stringify({ endpoint: route.apiPath, buyerModeSafe: route.buyerModeSafe, hiddenInBuyerMode: route.hiddenInBuyerMode, primaryEndpoints: data.bundle.apiBinding.primaryEndpoints.filter(e => e.includes(route.apiPath.split('/:')[0])).slice(0, 4) }, null, 2);
      document.querySelectorAll('.route').forEach(btn => btn.classList.toggle('active', btn.dataset.route === routePath));
    }
    document.querySelectorAll('.route').forEach(btn => btn.addEventListener('click', () => renderRoute(btn.dataset.route)));
    document.querySelectorAll('.persona').forEach(btn => btn.addEventListener('click', () => { current.persona = btn.dataset.persona; renderRoute(btn.dataset.route); }));
    renderMetrics(); renderRoute('/');
  </script>
</body>
</html>`;
}

export function renderCommandCenterWebAppMarkdown(bundle: CommandCenterWebAppBundle): string {
  const routes = bundle.routes.map((route) => `- ${route.route} — ${route.title} — ${route.buyerModeSafe ? 'buyer-safe' : 'guarded'} — API: ${route.apiPath}`).join('\n');
  const personas = bundle.personaModes.map((persona) => `- ${persona.label}: ${persona.purpose} Default: ${persona.defaultRoute}`).join('\n');
  return `# AIPC Command Center Web App\n\n## App kind\n${bundle.appKind}\n\n## Persona modes\n${personas}\n\n## Routes\n${routes}\n\n## Buyer safety\n- Buyer-visible routes: ${bundle.buyerSafetyReport.buyerVisibleRoutes}\n- Guarded mutation routes: ${bundle.buyerSafetyReport.mutationRoutesHidden}\n- Redaction default: ${bundle.buyerSafetyReport.redactionDefault}\n`;
}

function escapeHtml(value: unknown): string {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}
