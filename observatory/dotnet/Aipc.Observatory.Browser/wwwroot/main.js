import { dotnet } from './_framework/dotnet.js';
try {
  const runtime = await dotnet.withDiagnosticTracing(false).withApplicationArgumentsFromQuery().create();
  await runtime.runMain();
} catch (error) {
  const host = document.getElementById('out');
  if (host) host.textContent = `AIPC Observatory failed to start: ${error?.message ?? error}`;
  throw error;
}
