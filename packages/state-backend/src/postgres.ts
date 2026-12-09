import { mkdirSync, writeFileSync } from 'fs';
import { join, resolve } from 'path';
import { buildSqliteSchemaSql, canonicalStateEntities } from './sqlite';
import { sha256Stable } from './object-storage-contract';

export interface PostgresBackendProfile {
  schemaVersion: 'aipc.postgres-backend-profile.v1';
  generatedAt: string;
  root: string;
  schemaHash: string;
  connectionEnv: {
    host: string;
    port: string;
    database: string;
    user: string;
    passwordRef: string;
    sslMode: string;
  };
  entities: ReturnType<typeof canonicalStateEntities>;
  healthchecks: string[];
  notes: string[];
}

export function buildPostgresSchemaSql(): string {
  const sqlite = buildSqliteSchemaSql();
  return sqlite
    .replace('-- AIPC local/offline SQLite profile schema.', '-- AIPC enterprise Postgres profile schema.')
    .replace('PRAGMA foreign_keys = ON;\n\n', '')
    .replace(/INTEGER NOT NULL DEFAULT 0/g, 'BOOLEAN NOT NULL DEFAULT FALSE');
}

export function createPostgresBackendProfile(root: string, env: Record<string, string | undefined> = process.env): PostgresBackendProfile {
  const resolved = resolve(root);
  mkdirSync(resolved, { recursive: true });
  const schema = buildPostgresSchemaSql();
  const profile: PostgresBackendProfile = {
    schemaVersion: 'aipc.postgres-backend-profile.v1',
    generatedAt: new Date().toISOString(),
    root: resolved,
    schemaHash: sha256Stable(schema),
    connectionEnv: {
      host: env.AIPC_POSTGRES_HOST ?? 'postgres',
      port: env.AIPC_POSTGRES_PORT ?? '5432',
      database: env.AIPC_POSTGRES_DB ?? 'aipc',
      user: env.AIPC_POSTGRES_USER ?? 'aipc',
      passwordRef: 'AIPC_POSTGRES_PASSWORD',
      sslMode: env.AIPC_POSTGRES_SSLMODE ?? 'disable'
    },
    entities: canonicalStateEntities(),
    healthchecks: [
      'SELECT 1;',
      'SELECT COUNT(*) FROM policies;',
      'SELECT COUNT(*) FROM evidence_bundles;',
      'SELECT COUNT(*) FROM runtime_decisions;'
    ],
    notes: [
      'Postgres profile is used by docker/compose.enterprise.yml and diligence-style local deployments.',
      'Credentials are environment-provided; no production secret is committed in source or image layers.',
      'KMS, WORM retention and enterprise IAM are buyer integration responsibilities with explicit adapter contracts.'
    ]
  };
  writeFileSync(join(resolved, 'schema.postgres.sql'), schema, 'utf8');
  writeFileSync(join(resolved, 'postgres-profile.json'), `${JSON.stringify(profile, null, 2)}\n`, 'utf8');
  return profile;
}

export function renderPostgresReadinessSql(): string {
  return `SELECT 'aipc-postgres-ready' AS status;\nSELECT COUNT(*) AS policies FROM policies;\nSELECT COUNT(*) AS evidence_bundles FROM evidence_bundles;\nSELECT COUNT(*) AS runtime_decisions FROM runtime_decisions;\n`;
}
