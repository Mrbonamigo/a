import { existsSync, readFileSync, writeFileSync, mkdirSync } from 'fs';
import { dirname, join } from 'path';

export interface DependencyInventoryItem {
  name: string;
  versionRange: string;
  scope: 'dependencies' | 'devDependencies' | 'peerDependencies' | 'optionalDependencies';
}

export interface DependencyInventory {
  schemaVersion: 'aipc.dependency-inventory.v1';
  generatedAt: string;
  packageName: string;
  packageVersion: string;
  packageManager: 'npm';
  totalDependencies: number;
  items: DependencyInventoryItem[];
  auditCommand: string;
  caveat: string;
}

export function buildDependencyInventory(rootDir = process.cwd()): DependencyInventory {
  const packagePath = join(rootDir, 'package.json');
  if (!existsSync(packagePath)) throw new Error(`package.json not found at ${packagePath}`);
  const pkg = JSON.parse(readFileSync(packagePath, 'utf8')) as Record<string, any>;
  const scopes: DependencyInventoryItem['scope'][] = ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies'];
  const items = scopes.flatMap((scope) => Object.entries(pkg[scope] ?? {}).map(([name, versionRange]) => ({ name, versionRange: String(versionRange), scope })));
  return {
    schemaVersion: 'aipc.dependency-inventory.v1',
    generatedAt: new Date().toISOString(),
    packageName: String(pkg.name ?? 'aipc'),
    packageVersion: String(pkg.version ?? '0.0.0'),
    packageManager: 'npm',
    totalDependencies: items.length,
    items: items.sort((a, b) => `${a.scope}:${a.name}`.localeCompare(`${b.scope}:${b.name}`)),
    auditCommand: 'npm audit --omit=dev',
    caveat: 'This is a dependency inventory/SBOM-lite artifact, not an independent vulnerability assessment.'
  };
}

export function writeDependencyInventory(outPath: string, rootDir = process.cwd()): DependencyInventory {
  const inventory = buildDependencyInventory(rootDir);
  mkdirSync(dirname(outPath), { recursive: true });
  writeFileSync(outPath, `${JSON.stringify(inventory, null, 2)}\n`, 'utf8');
  return inventory;
}
