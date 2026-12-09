'use client';

import { AnimatePresence, motion } from 'framer-motion';
import {
  Activity,
  AlertTriangle,
  BadgeCheck,
  Boxes,
  BrainCircuit,
  Braces,
  ChevronRight,
  CircleDot,
  Command,
  Database,
  FileCheck2,
  Fingerprint,
  Gauge,
  GitBranch,
  Globe2,
  Layers3,
  LockKeyhole,
  Network,
  Play,
  Radar,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  SquareTerminal,
  Workflow,
  Zap
} from 'lucide-react';
import { useMemo, useState } from 'react';
import type { CSSProperties, ReactNode } from 'react';
import {
  commandCenterBundle,
  commandCenterModel,
  premiumCommandCenter,
  type CommandCenterRoute,
  type CommandCenterScreen,
  type PremiumTone
} from '../src/lib/aipc-command-center-data';

const routeIcons: Record<string, ReactNode> = {
  command_center: <Radar size={18} />,
  policy_studio: <Braces size={18} />,
  agent_graph: <Network size={18} />,
  plan_review: <Workflow size={18} />,
  blast_radius: <AlertTriangle size={18} />,
  compliance_matrix: <FileCheck2 size={18} />,
  decision_explorer: <Fingerprint size={18} />,
  incident_reconstruction: <GitBranch size={18} />,
  evidence_room: <Database size={18} />,
  registry: <Boxes size={18} />,
  test_lab: <Activity size={18} />,
  mcp_tools: <SquareTerminal size={18} />
};

const personaAccent: Record<string, string> = {
  ciso: 'Security lens',
  platform_engineering: 'Build lens',
  legal_compliance: 'Evidence lens',
  buyer_viewer: 'Buyer-safe lens',
  founder_internal: 'Full control lens'
};

const screenNarrative: Record<string, string> = {
  command_center: 'The executive cockpit: a 90-second product proof surface that explains the thesis before the buyer asks for a call.',
  policy_studio: 'AIPL is treated as the crown jewel: compiler, diagnostics, semantics and generated governance proof in one place.',
  agent_graph: 'The permission map makes agent behavior visible, inspectable and defensible instead of hand-waved.',
  plan_review: 'Before/after governance changes are framed as a controllable release process, not an operational leap of faith.',
  blast_radius: 'Risk is turned into an explainable scenario engine with guardrails, confidence and exportable evidence.',
  compliance_matrix: 'Controls, limitations and proof packets become buyer-readable without pretending the software is a law firm.',
  decision_explorer: 'Runtime decisions can be replayed as auditable traces, which is where dashboard-only competitors get thin.',
  incident_reconstruction: 'When something goes wrong, the product can reconstruct what happened instead of pointing at raw logs.',
  evidence_room: 'The review room packages the product into CISO, legal, platform and buyer narratives with redaction by default.',
  registry: 'Policies, versions, lifecycle stage and release posture stay organized as a transferable asset inventory.',
  test_lab: 'Simulation, golden traces and attack tests make the governance language feel executable, not ornamental.',
  mcp_tools: 'MCP governance is shown as a live control boundary for tool calls, approvals and runtime enforcement.'
};

function toneClass(tone: string) {
  return `tone-${tone === 'danger' ? 'danger' : tone === 'warning' ? 'warning' : tone === 'good' ? 'good' : 'neutral'}`;
}

function routeForScreen(screen: CommandCenterScreen): CommandCenterRoute {
  return commandCenterBundle.routes.find((route) => route.id === screen.id) ?? commandCenterBundle.routes[0];
}

export default function PremiumCommandCenterPage() {
  const [activeScreenId, setActiveScreenId] = useState<CommandCenterScreen['id']>(commandCenterModel.screens[0].id);
  const [personaId, setPersonaId] = useState<string>('buyer_viewer');
  const [buyerMode, setBuyerMode] = useState(true);
  const [redaction, setRedaction] = useState(84);
  const [blastRadius, setBlastRadius] = useState(42);
  const [simulationLoad, setSimulationLoad] = useState(68);
  const [scenarioIndex, setScenarioIndex] = useState(0);
  const [commandIndex, setCommandIndex] = useState(0);
  const [search, setSearch] = useState('');

  const activeScreen = useMemo(
    () => commandCenterModel.screens.find((screen) => screen.id === activeScreenId) ?? commandCenterModel.screens[0],
    [activeScreenId]
  );
  const activeRoute = routeForScreen(activeScreen);
  const activeScenario = commandCenterModel.demoScenarios[scenarioIndex % commandCenterModel.demoScenarios.length];
  const activePersona = commandCenterBundle.personaModes.find((persona) => persona.id === personaId) ?? commandCenterBundle.personaModes[3];
  const selectedCommand = premiumCommandCenter.commandPalette[commandIndex % premiumCommandCenter.commandPalette.length];
  const filteredScreens = commandCenterModel.screens.filter((screen) => {
    const haystack = `${screen.title} ${screen.proves} ${screen.route}`.toLowerCase();
    return haystack.includes(search.trim().toLowerCase());
  });
  const guardedByBuyerMode = buyerMode && !activeRoute.buyerModeSafe;
  const evidenceScore = Math.round((redaction * 0.38) + (simulationLoad * 0.34) + ((100 - blastRadius) * 0.28));

  return (
    <main className="premium-shell">
      <AmbientStage />
      <aside className="side-rail" aria-label="AIPC Command Center navigation">
        <motion.div className="brand-card" initial={{ opacity: 0, y: 16 }} animate={{ opacity: 1, y: 0 }}>
          <div className="brand-orb"><BrainCircuit size={24} /></div>
          <div>
            <span className="micro-label">AIPC</span>
            <strong>Command Center</strong>
          </div>
        </motion.div>

        <div className="side-section">
          <div className="section-title">Persona</div>
          <div className="persona-stack">
            {commandCenterBundle.personaModes.map((persona) => (
              <motion.button
                type="button"
                key={persona.id}
                className={`persona-pill ${persona.id === personaId ? 'is-active' : ''}`}
                onClick={() => {
                  setPersonaId(persona.id);
                  const matchingRoute = commandCenterModel.screens.find((screen) => screen.route === persona.defaultRoute);
                  if (matchingRoute) setActiveScreenId(matchingRoute.id);
                }}
                whileHover={{ x: 4 }}
                whileTap={{ scale: 0.98 }}
              >
                <span>{persona.label}</span>
                <small>{personaAccent[persona.id]}</small>
              </motion.button>
            ))}
          </div>
        </div>

        <div className="side-section compact-search">
          <div className="section-title">Screens</div>
          <label className="search-box">
            <Command size={15} />
            <input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Filter cockpit…" />
          </label>
          <div className="route-stack">
            {filteredScreens.map((screen) => (
              <motion.button
                type="button"
                key={screen.id}
                className={`route-pill ${screen.id === activeScreen.id ? 'is-active' : ''}`}
                onClick={() => setActiveScreenId(screen.id)}
                whileHover={{ x: 5 }}
                whileTap={{ scale: 0.98 }}
              >
                <span className="route-icon">{routeIcons[screen.id]}</span>
                <span>
                  <strong>{screen.title}</strong>
                  <small>{screen.buyerModeSafe ? 'Buyer-safe' : 'Guarded surface'}</small>
                </span>
              </motion.button>
            ))}
          </div>
        </div>
      </aside>

      <section className="workspace">
        <TopCommandBar
          personaLabel={activePersona.label}
          buyerMode={buyerMode}
          setBuyerMode={setBuyerMode}
          selectedCommand={selectedCommand}
          advanceCommand={() => setCommandIndex((value) => value + 1)}
        />

        <section className="hero-grid">
          <motion.article className="hero-panel" initial={{ opacity: 0, y: 20 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.55 }}>
            <div className="hero-kicker"><Sparkles size={16} /> Agent Governance as Code</div>
            <h1>{premiumCommandCenter.valuationPositioning.headline}</h1>
            <p>{commandCenterModel.posture.summary}</p>
            <div className="hero-actions">
              <motion.button className="primary-action" whileHover={{ y: -2 }} whileTap={{ scale: 0.98 }}>
                <Play size={17} /> Run guided buyer demo
              </motion.button>
              <motion.button className="ghost-action" whileHover={{ y: -2 }} whileTap={{ scale: 0.98 }}>
                <FileCheck2 size={17} /> Generate evidence packet
              </motion.button>
              <motion.button className="ghost-action muted" whileHover={{ y: -2 }} whileTap={{ scale: 0.98 }}>
                <Globe2 size={17} /> Open API catalog
              </motion.button>
            </div>
            <div className="valuation-strip">
              <span>Strategic ceiling</span>
              <strong>{premiumCommandCenter.valuationPositioning.referenceValue}</strong>
              <small>UI narrative aligned to product depth, standard-setting option value and buyer self-review.</small>
            </div>
          </motion.article>

          <motion.article className="radar-panel" initial={{ opacity: 0, scale: 0.96 }} animate={{ opacity: 1, scale: 1 }} transition={{ duration: 0.55, delay: 0.08 }}>
            <RiskRadar blastRadius={blastRadius} evidenceScore={evidenceScore} />
          </motion.article>
        </section>

        <section className="metric-grid">
          {commandCenterModel.metrics.map((metric, index) => (
            <MetricCard key={metric.id} index={index} tone={metric.tone} label={metric.label} value={metric.value} meaning={metric.meaning} />
          ))}
          {premiumCommandCenter.premiumMetrics.map((metric, index) => (
            <MetricCard key={metric.label} index={index + commandCenterModel.metrics.length} tone={metric.tone as PremiumTone} label={metric.label} value={metric.value} meaning={metric.detail} />
          ))}
        </section>

        <section className="control-grid">
          <motion.article className="glass-card screen-console" layout>
            <AnimatePresence mode="wait">
              <motion.div key={activeScreen.id} initial={{ opacity: 0, y: 18 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -14 }} transition={{ duration: 0.28 }}>
                <div className="console-topline">
                  <span className="route-badge">{activeScreen.route}</span>
                  <span className={`safety-badge ${activeRoute.buyerModeSafe ? 'safe' : 'guarded'}`}>{activeRoute.buyerModeSafe ? 'Buyer-safe' : 'Guarded'}</span>
                </div>
                <h2>{activeScreen.title}</h2>
                <p className="screen-narrative">{screenNarrative[activeScreen.id]}</p>
                <div className="proof-box">
                  <span>What this screen proves</span>
                  <p>{activeScreen.proves}</p>
                </div>
                <div className="interpretation-grid">
                  <div>
                    <span>How to interpret</span>
                    <p>{activeScreen.howToInterpret}</p>
                  </div>
                  <div>
                    <span>Data requirements</span>
                    <ul>
                      {activeScreen.dataRequirements.map((item) => <li key={item}>{item}</li>)}
                    </ul>
                  </div>
                </div>
                <div className="action-cloud">
                  {(guardedByBuyerMode ? ['Open redacted explanation', 'Request safe export', 'View limitation note'] : activeScreen.primaryActions).map((action) => (
                    <motion.button key={action} type="button" whileHover={{ y: -2 }} whileTap={{ scale: 0.98 }}>
                      <Zap size={14} /> {action}
                    </motion.button>
                  ))}
                </div>
              </motion.div>
            </AnimatePresence>
          </motion.article>

          <motion.article className="glass-card regulator-panel" layout>
            <div className="panel-heading">
              <div>
                <span className="micro-label">Live controls</span>
                <h3>Buyer-safe simulation</h3>
              </div>
              <SlidersHorizontal size={20} />
            </div>
            <Slider label="Redaction strength" value={redaction} setValue={setRedaction} suffix="%" />
            <Slider label="Blast radius exposure" value={blastRadius} setValue={setBlastRadius} suffix="%" inverted />
            <Slider label="Simulation load" value={simulationLoad} setValue={setSimulationLoad} suffix="%" />
            <div className="score-orb-row">
              <div className="score-orb" style={{ '--score': `${evidenceScore}%` } as CSSProperties}>
                <strong>{evidenceScore}</strong>
                <span>proof score</span>
              </div>
              <p>Controls respond visually, but buyer mode never exposes raw prompts, secrets or mutation actions.</p>
            </div>
          </motion.article>
        </section>

        <section className="layer-grid">
          <article className="glass-card wide-card">
            <div className="panel-heading">
              <div>
                <span className="micro-label">Architecture narrative</span>
                <h3>Governance stack, from language to proof</h3>
              </div>
              <Layers3 size={20} />
            </div>
            <div className="layer-stack">
              {premiumCommandCenter.governanceLayers.map((layer, index) => (
                <motion.div className="layer-row" key={layer.id} initial={{ opacity: 0, x: -14 }} animate={{ opacity: 1, x: 0 }} transition={{ delay: index * 0.04 }}>
                  <div className="layer-index">0{index + 1}</div>
                  <div>
                    <strong>{layer.title}</strong>
                    <p>{layer.description}</p>
                  </div>
                  <div className="strength-track"><span style={{ width: `${layer.strength}%` }} /></div>
                </motion.div>
              ))}
            </div>
          </article>

          <article className="glass-card timeline-card">
            <div className="panel-heading">
              <div>
                <span className="micro-label">Proof path</span>
                <h3>Declare → prove</h3>
              </div>
              <ShieldCheck size={20} />
            </div>
            <div className="timeline">
              {premiumCommandCenter.timeline.map((step, index) => (
                <motion.div className="timeline-step" key={step.title} initial={{ opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: index * 0.05 }}>
                  <span>{index + 1}</span>
                  <div><strong>{step.title}</strong><p>{step.detail}</p></div>
                </motion.div>
              ))}
            </div>
          </article>
        </section>

        <section className="demo-grid">
          <article className="glass-card scenario-card">
            <div className="panel-heading">
              <div>
                <span className="micro-label">Guided demo</span>
                <h3>{activeScenario.title}</h3>
              </div>
              <BadgeCheck size={20} />
            </div>
            <div className="scenario-persona">{activeScenario.persona}</div>
            <p>{activeScenario.problem}</p>
            <div className="scenario-steps">
              <ScenarioStep label="Policy" value={activeScenario.policy} />
              <ScenarioStep label="Plan" value={activeScenario.plan} />
              <ScenarioStep label="Enforcement" value={activeScenario.enforcement} />
              <ScenarioStep label="Evidence" value={activeScenario.evidence} />
            </div>
            <div className="scenario-footer">
              <button type="button" onClick={() => setScenarioIndex((value) => value + 1)}>Next scenario <ChevronRight size={16} /></button>
              <span>Export: {activeScenario.exportNext}</span>
            </div>
          </article>

          <article className="glass-card api-card">
            <div className="panel-heading">
              <div>
                <span className="micro-label">Route contract</span>
                <h3>{activeRoute.apiPath}</h3>
              </div>
              <SquareTerminal size={20} />
            </div>
            <div className="api-console">
              <pre>{JSON.stringify({
                route: activeRoute.route,
                screen: activeRoute.title,
                dataBinding: activeRoute.dataBinding,
                buyerModeSafe: activeRoute.buyerModeSafe,
                hiddenInBuyerMode: activeRoute.hiddenInBuyerMode,
                safeDemoActions: guardedByBuyerMode ? ['redacted_explanation', 'safe_export'] : activeRoute.safeDemoActions
              }, null, 2)}</pre>
            </div>
            <div className="export-list">
              {activeScreen.exportArtifacts.map((artifact) => <span key={artifact}><FileCheck2 size={13} /> {artifact}</span>)}
            </div>
          </article>
        </section>

        <section className="buyer-room-strip">
          <div>
            <span className="micro-label">Command palette</span>
            <strong>{selectedCommand}</strong>
          </div>
          <button type="button" onClick={() => setCommandIndex((value) => value + 1)}><Command size={16} /> Cycle command</button>
          <button type="button"><LockKeyhole size={16} /> Export redacted room</button>
          <button type="button"><Gauge size={16} /> Run readiness sweep</button>
        </section>
      </section>
    </main>
  );
}

function AmbientStage() {
  return (
    <div className="ambient-stage" aria-hidden="true">
      <div className="aurora aurora-a" />
      <div className="aurora aurora-b" />
      <div className="aurora aurora-c" />
      <div className="noise-layer" />
    </div>
  );
}

function TopCommandBar({ personaLabel, buyerMode, setBuyerMode, selectedCommand, advanceCommand }: {
  personaLabel: string;
  buyerMode: boolean;
  setBuyerMode: (value: boolean) => void;
  selectedCommand: string;
  advanceCommand: () => void;
}) {
  return (
    <header className="top-command-bar">
      <div className="command-left">
        <span className="live-dot" />
        <div>
          <strong>{commandCenterModel.policy.policyName}</strong>
          <small>{commandCenterModel.policy.policyVersion} · {commandCenterModel.policy.stage} · {personaLabel}</small>
        </div>
      </div>
      <button type="button" className="mini-command" onClick={advanceCommand}>
        <Command size={15} /> {selectedCommand}
      </button>
      <label className="buyer-toggle">
        <input type="checkbox" checked={buyerMode} onChange={(event) => setBuyerMode(event.target.checked)} />
        <span />
        Buyer-safe mode
      </label>
    </header>
  );
}

function MetricCard({ label, value, meaning, tone, index }: { label: string; value: string | number; meaning: string; tone: PremiumTone; index: number }) {
  return (
    <motion.article className={`metric-card ${toneClass(tone)}`} initial={{ opacity: 0, y: 18 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: index * 0.035 }} whileHover={{ y: -5, scale: 1.01 }}>
      <span>{label}</span>
      <strong>{value}</strong>
      <p>{meaning}</p>
    </motion.article>
  );
}

function RiskRadar({ blastRadius, evidenceScore }: { blastRadius: number; evidenceScore: number }) {
  return (
    <div className="risk-radar">
      <div className="radar-grid" />
      <motion.div className="radar-sweep" animate={{ rotate: 360 }} transition={{ duration: 8, repeat: Infinity, ease: 'linear' }} />
      {premiumCommandCenter.riskNodes.map((node) => (
        <motion.div
          key={node.name}
          className={`risk-node risk-${node.risk}`}
          style={{ left: `${node.x}%`, top: `${node.y}%` }}
          initial={{ scale: 0.7, opacity: 0 }}
          animate={{ scale: 1, opacity: 1 }}
          whileHover={{ scale: 1.18 }}
        >
          <CircleDot size={14} />
          <span>{node.name}</span>
        </motion.div>
      ))}
      <div className="radar-core">
        <span>Evidence</span>
        <strong>{evidenceScore}</strong>
        <small>Blast radius {blastRadius}%</small>
      </div>
    </div>
  );
}

function Slider({ label, value, setValue, suffix, inverted = false }: { label: string; value: number; setValue: (value: number) => void; suffix: string; inverted?: boolean }) {
  const score = inverted ? 100 - value : value;
  return (
    <label className="premium-slider">
      <span><strong>{label}</strong><em>{value}{suffix}</em></span>
      <input type="range" min={0} max={100} value={value} onChange={(event) => setValue(Number(event.target.value))} style={{ '--range': `${score}%` } as CSSProperties} />
    </label>
  );
}

function ScenarioStep({ label, value }: { label: string; value: string }) {
  return (
    <div className="scenario-step">
      <span>{label}</span>
      <p>{value}</p>
    </div>
  );
}
