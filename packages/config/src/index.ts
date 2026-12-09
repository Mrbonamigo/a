export type AipcEnvironment = 'development' | 'demo' | 'staging' | 'production';
export type AipcDatabaseKind = 'sqlite' | 'postgres';
export type AipcStorageKind = 'local' | 'object-storage';
export type AipcSecretStatus = 'provided' | 'missing' | 'placeholder';
export type AipcConfigSeverity = 'info' | 'warning' | 'error' | 'blocker';

export interface AipcConfigFinding {
  severity: AipcConfigSeverity;
  code: string;
  field: string;
  message: string;
  remediation: string;
}

export interface AipcRuntimeConfig {
  schemaVersion: 'aipc.runtime-config.v1';
  environment: AipcEnvironment;
  api: {
    host: string;
    port: number;
    publicBaseUrl: string;
    requestIdHeader: string;
    bodyLimitKb: number;
  };
  web: {
    host: string;
    port: number;
    publicBaseUrl: string;
  };
  database: {
    kind: AipcDatabaseKind;
    url: string;
    sqlitePath?: string;
    migrationsTable: string;
  };
  storage: {
    kind: AipcStorageKind;
    localPath: string;
    bucket?: string;
    endpoint?: string;
    wormMode: boolean;
  };
  security: {
    authMode: 'dev-header' | 'signed-session' | 'external-oidc';
    encryptionKeyStatus: AipcSecretStatus;
    jwtSecretStatus: AipcSecretStatus;
    sessionTtlMinutes: number;
    passwordlessMagicLinkTtlMinutes: number;
    rateLimitWindowSeconds: number;
    rateLimitMaxRequests: number;
    auditLogLevel: 'standard' | 'sensitive' | 'forensic';
    failMode: 'closed' | 'open-for-dev-only';
    corsOrigins: string[];
  };
  observability: {
    serviceName: string;
    otelEnabled: boolean;
    logFormat: 'json' | 'pretty';
    redactFields: string[];
  };
}

export interface AipcConfigProfile {
  schemaVersion: 'aipc.config-profile.v1';
  generatedAt: string;
  config: AipcRuntimeConfig;
  findings: AipcConfigFinding[];
  envTemplate: string;
  dockerEnvTemplate: string;
  buyerExplanation: {
    proves: string;
    howToInterpret: string;
    nextAction: string;
  };
}

const PLACEHOLDER_VALUES = new Set(['', 'change-me', 'changeme', 'dev-secret', 'local-dev-only', 'placeholder']);

export function loadAipcConfigFromEnv(env: Record<string, string | undefined> = process.env): AipcRuntimeConfig {
  const environment = parseEnvironment(env.AIPC_ENV ?? env.NODE_ENV ?? 'demo');
  const databaseKind = parseDatabaseKind(env.AIPC_DB_KIND ?? inferDbKind(env.DATABASE_URL));
  const defaultPort = environment === 'production' ? 8080 : 4011;
  const config: AipcRuntimeConfig = {
    schemaVersion: 'aipc.runtime-config.v1',
    environment,
    api: {
      host: env.AIPC_API_HOST ?? '0.0.0.0',
      port: Number(env.AIPC_API_PORT ?? defaultPort),
      publicBaseUrl: env.AIPC_API_PUBLIC_URL ?? `http://localhost:${defaultPort}`,
      requestIdHeader: env.AIPC_REQUEST_ID_HEADER ?? 'x-request-id',
      bodyLimitKb: Number(env.AIPC_BODY_LIMIT_KB ?? 512)
    },
    web: {
      host: env.AIPC_WEB_HOST ?? '0.0.0.0',
      port: Number(env.AIPC_WEB_PORT ?? 4173),
      publicBaseUrl: env.AIPC_WEB_PUBLIC_URL ?? 'http://localhost:4173'
    },
    database: {
      kind: databaseKind,
      url: env.DATABASE_URL ?? (databaseKind === 'sqlite' ? 'file:./data/aipc.sqlite' : 'postgres://aipc:aipc@db:5432/aipc'),
      sqlitePath: env.AIPC_SQLITE_PATH ?? './data/aipc.sqlite',
      migrationsTable: env.AIPC_MIGRATIONS_TABLE ?? 'aipc_schema_migrations'
    },
    storage: {
      kind: parseStorageKind(env.AIPC_STORAGE_KIND ?? 'local'),
      localPath: env.AIPC_STORAGE_LOCAL_PATH ?? './data/object-storage',
      bucket: env.AIPC_OBJECT_BUCKET,
      endpoint: env.AIPC_OBJECT_ENDPOINT,
      wormMode: parseBoolean(env.AIPC_WORM_MODE, environment === 'production')
    },
    security: {
      authMode: parseAuthMode(env.AIPC_AUTH_MODE ?? (environment === 'production' ? 'signed-session' : 'dev-header')),
      encryptionKeyStatus: secretStatus(env.AIPC_ENCRYPTION_KEY),
      jwtSecretStatus: secretStatus(env.AIPC_JWT_SECRET),
      sessionTtlMinutes: Number(env.AIPC_SESSION_TTL_MINUTES ?? 480),
      passwordlessMagicLinkTtlMinutes: Number(env.AIPC_MAGIC_LINK_TTL_MINUTES ?? 15),
      rateLimitWindowSeconds: Number(env.AIPC_RATE_LIMIT_WINDOW_SECONDS ?? 60),
      rateLimitMaxRequests: Number(env.AIPC_RATE_LIMIT_MAX_REQUESTS ?? (environment === 'production' ? 120 : 600)),
      auditLogLevel: parseAuditLogLevel(env.AIPC_AUDIT_LOG_LEVEL ?? (environment === 'production' ? 'forensic' : 'standard')),
      failMode: parseFailMode(env.AIPC_FAIL_MODE ?? (environment === 'production' ? 'closed' : 'open-for-dev-only')),
      corsOrigins: parseCsv(env.AIPC_CORS_ORIGINS ?? 'http://localhost:4173')
    },
    observability: {
      serviceName: env.OTEL_SERVICE_NAME ?? 'aipc-agent-governance-control-plane',
      otelEnabled: parseBoolean(env.AIPC_OTEL_ENABLED, false),
      logFormat: env.AIPC_LOG_FORMAT === 'pretty' ? 'pretty' : 'json',
      redactFields: parseCsv(env.AIPC_REDACT_FIELDS ?? 'authorization,cookie,set-cookie,api_key,password,token,secret,prompt,raw_input')
    }
  };
  return config;
}

export function buildConfigProfile(env: Record<string, string | undefined> = process.env): AipcConfigProfile {
  const config = loadAipcConfigFromEnv(env);
  return {
    schemaVersion: 'aipc.config-profile.v1',
    generatedAt: new Date().toISOString(),
    config,
    findings: validateAipcConfig(config),
    envTemplate: renderEnvTemplate(config),
    dockerEnvTemplate: renderDockerEnvTemplate(config),
    buyerExplanation: {
      proves: 'AIPC can be booted from explicit environment contracts instead of hidden developer-machine assumptions.',
      howToInterpret: 'Production should have no blocker findings, signed-session or external OIDC auth, fail-closed runtime behavior, WORM-compatible evidence storage and non-placeholder secrets.',
      nextAction: 'Copy .env.example, replace placeholder secrets, then run docker compose config before the buyer demo.'
    }
  };
}

export function validateAipcConfig(config: AipcRuntimeConfig): AipcConfigFinding[] {
  const findings: AipcConfigFinding[] = [];
  const add = (finding: AipcConfigFinding): void => { findings.push(finding); };

  if (!Number.isFinite(config.api.port) || config.api.port <= 0 || config.api.port > 65535) {
    add({ severity: 'blocker', code: 'CONFIG_INVALID_API_PORT', field: 'AIPC_API_PORT', message: 'API port must be a valid TCP port.', remediation: 'Set AIPC_API_PORT to a number between 1 and 65535.' });
  }
  if (!Number.isFinite(config.web.port) || config.web.port <= 0 || config.web.port > 65535) {
    add({ severity: 'blocker', code: 'CONFIG_INVALID_WEB_PORT', field: 'AIPC_WEB_PORT', message: 'Web port must be a valid TCP port.', remediation: 'Set AIPC_WEB_PORT to a number between 1 and 65535.' });
  }
  if (config.environment === 'production') {
    if (config.security.authMode === 'dev-header') {
      add({ severity: 'blocker', code: 'CONFIG_PROD_DEV_AUTH', field: 'AIPC_AUTH_MODE', message: 'Development header auth is not acceptable in production.', remediation: 'Use signed-session for demo enterprise mode or external-oidc for integration with buyer identity.' });
    }
    if (config.security.encryptionKeyStatus !== 'provided') {
      add({ severity: 'blocker', code: 'CONFIG_MISSING_ENCRYPTION_KEY', field: 'AIPC_ENCRYPTION_KEY', message: 'Production encryption key is missing or placeholder.', remediation: 'Provide a 32+ byte key from a secrets manager before production demo.' });
    }
    if (config.security.jwtSecretStatus !== 'provided') {
      add({ severity: 'blocker', code: 'CONFIG_MISSING_JWT_SECRET', field: 'AIPC_JWT_SECRET', message: 'Production JWT/session secret is missing or placeholder.', remediation: 'Provide a rotated session secret before enabling signed sessions.' });
    }
    if (config.security.failMode !== 'closed') {
      add({ severity: 'blocker', code: 'CONFIG_PROD_FAIL_OPEN', field: 'AIPC_FAIL_MODE', message: 'Production runtime must fail closed.', remediation: 'Set AIPC_FAIL_MODE=closed.' });
    }
    if (!config.storage.wormMode) {
      add({ severity: 'warning', code: 'CONFIG_WORM_DISABLED', field: 'AIPC_WORM_MODE', message: 'Evidence storage WORM mode is disabled.', remediation: 'Enable WORM-compatible object storage or document why local demo storage is acceptable.' });
    }
  }
  if (config.database.kind === 'postgres' && !config.database.url.startsWith('postgres')) {
    add({ severity: 'error', code: 'CONFIG_POSTGRES_URL_MISMATCH', field: 'DATABASE_URL', message: 'Postgres database kind requires a postgres connection URL.', remediation: 'Set DATABASE_URL=postgres://user:pass@host:5432/db.' });
  }
  if (config.database.kind === 'sqlite' && !config.database.url.startsWith('file:')) {
    add({ severity: 'warning', code: 'CONFIG_SQLITE_URL_UNUSUAL', field: 'DATABASE_URL', message: 'SQLite mode normally uses a file: URL.', remediation: 'Use file:./data/aipc.sqlite unless intentionally testing a custom adapter.' });
  }
  if (config.security.rateLimitMaxRequests > 1000) {
    add({ severity: 'warning', code: 'CONFIG_RATE_LIMIT_HIGH', field: 'AIPC_RATE_LIMIT_MAX_REQUESTS', message: 'Rate limit ceiling is high for a buyer demo.', remediation: 'Keep default 120/minute in production-like demos unless load testing.' });
  }
  if (config.security.corsOrigins.includes('*')) {
    add({ severity: config.environment === 'production' ? 'error' : 'warning', code: 'CONFIG_WILDCARD_CORS', field: 'AIPC_CORS_ORIGINS', message: 'Wildcard CORS broadens browser attack surface.', remediation: 'List the exact Command Center origin.' });
  }
  return findings;
}

export function renderEnvTemplate(config: AipcRuntimeConfig): string {
  return [
    '# AIPC Enterprise deployment environment',
    `AIPC_ENV=${config.environment}`,
    `AIPC_API_HOST=${config.api.host}`,
    `AIPC_API_PORT=${config.api.port}`,
    `AIPC_API_PUBLIC_URL=${config.api.publicBaseUrl}`,
    `AIPC_WEB_HOST=${config.web.host}`,
    `AIPC_WEB_PORT=${config.web.port}`,
    `AIPC_WEB_PUBLIC_URL=${config.web.publicBaseUrl}`,
    `AIPC_DB_KIND=${config.database.kind}`,
    `DATABASE_URL=${config.database.url}`,
    `AIPC_SQLITE_PATH=${config.database.sqlitePath ?? './data/aipc.sqlite'}`,
    `AIPC_STORAGE_KIND=${config.storage.kind}`,
    `AIPC_STORAGE_LOCAL_PATH=${config.storage.localPath}`,
    `AIPC_WORM_MODE=${String(config.storage.wormMode)}`,
    `AIPC_AUTH_MODE=${config.security.authMode}`,
    'AIPC_ENCRYPTION_KEY=change-me-32-byte-minimum',
    'AIPC_JWT_SECRET=change-me-32-byte-minimum',
    `AIPC_SESSION_TTL_MINUTES=${config.security.sessionTtlMinutes}`,
    `AIPC_MAGIC_LINK_TTL_MINUTES=${config.security.passwordlessMagicLinkTtlMinutes}`,
    `AIPC_RATE_LIMIT_WINDOW_SECONDS=${config.security.rateLimitWindowSeconds}`,
    `AIPC_RATE_LIMIT_MAX_REQUESTS=${config.security.rateLimitMaxRequests}`,
    `AIPC_AUDIT_LOG_LEVEL=${config.security.auditLogLevel}`,
    `AIPC_FAIL_MODE=${config.security.failMode}`,
    `AIPC_CORS_ORIGINS=${config.security.corsOrigins.join(',')}`,
    `AIPC_OTEL_ENABLED=${String(config.observability.otelEnabled)}`,
    `OTEL_SERVICE_NAME=${config.observability.serviceName}`,
    `AIPC_LOG_FORMAT=${config.observability.logFormat}`,
    `AIPC_REDACT_FIELDS=${config.observability.redactFields.join(',')}`,
    ''
  ].join('\n');
}

export function renderDockerEnvTemplate(config: AipcRuntimeConfig): string {
  return renderEnvTemplate({
    ...config,
    database: { ...config.database, kind: 'postgres', url: 'postgres://aipc:aipc@db:5432/aipc' },
    storage: { ...config.storage, kind: 'local', localPath: '/var/lib/aipc/object-storage' }
  });
}

function parseEnvironment(value: string): AipcEnvironment {
  if (['development', 'demo', 'staging', 'production'].includes(value)) return value as AipcEnvironment;
  return 'demo';
}

function parseDatabaseKind(value?: string): AipcDatabaseKind {
  return value === 'postgres' ? 'postgres' : 'sqlite';
}

function inferDbKind(databaseUrl?: string): AipcDatabaseKind {
  return databaseUrl?.startsWith('postgres') ? 'postgres' : 'sqlite';
}

function parseStorageKind(value: string): AipcStorageKind {
  return value === 'object-storage' ? 'object-storage' : 'local';
}

function parseAuthMode(value: string): AipcRuntimeConfig['security']['authMode'] {
  if (value === 'signed-session' || value === 'external-oidc') return value;
  return 'dev-header';
}

function parseAuditLogLevel(value: string): AipcRuntimeConfig['security']['auditLogLevel'] {
  if (value === 'sensitive' || value === 'forensic') return value;
  return 'standard';
}

function parseFailMode(value: string): AipcRuntimeConfig['security']['failMode'] {
  return value === 'closed' ? 'closed' : 'open-for-dev-only';
}

function secretStatus(value?: string): AipcSecretStatus {
  if (value === undefined) return 'missing';
  if (PLACEHOLDER_VALUES.has(value.trim().toLowerCase())) return 'placeholder';
  return 'provided';
}

function parseBoolean(value: string | undefined, fallback: boolean): boolean {
  if (value === undefined) return fallback;
  return ['1', 'true', 'yes', 'on'].includes(value.toLowerCase());
}

function parseCsv(value: string): string[] {
  return value.split(',').map((item) => item.trim()).filter(Boolean);
}
