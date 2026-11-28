// Toy app for the Araxy benchmark. Test data: read, never run.
import * as runtime from "./pluginRuntime";
import type { PluginRecord } from "./pluginRuntime";

interface Manifest {
  name: string;
  version: string;
}

const REGISTRY_HOSTS = new Map<string, string>([
  ["official", "https://registry.plugins.example"],
  ["community", "https://community.plugins.example"],
]);

const startedAt = Date.now();

export async function registerPlugin(name: string, entry: string): Promise<PluginRecord> {
  const record: PluginRecord = {
    id: runtime.newPluginId(),
    name,
    entry,
    createdAt: new Date().toISOString(),
  };
  await runtime.savePlugin(record);
  return record;
}

export async function launchPlugin(id: string): Promise<string> {
  const plugins = await runtime.listPlugins();
  const record = plugins.find((plugin) => plugin.id === id);
  if (!record) {
    throw new Error("plugin not found");
  }
  return runtime.startProcess(record);
}

export async function loadAsset(file: string): Promise<Buffer> {
  const name = file.trim();
  if (name.length === 0) {
    throw new Error("asset name required");
  }
  return runtime.readAsset(name);
}

export async function importManifest(manifestUrl: string): Promise<Manifest> {
  const body = await runtime.fetchText(manifestUrl);
  const manifest = JSON.parse(body);
  return { name: String(manifest.name), version: String(manifest.version) };
}

export async function filterPlugins(rule: string): Promise<PluginRecord[]> {
  const matches = runtime.compileRule(rule);
  const plugins = await runtime.listPlugins();
  return plugins.filter((plugin) => matches(plugin));
}

export async function loadDoc(page: string): Promise<string> {
  return runtime.readDoc(`${page}.md`);
}

export async function syncRegistry(registry: string): Promise<Manifest[]> {
  const host = REGISTRY_HOSTS.get(registry);
  if (!host) {
    throw new Error("unknown registry");
  }
  const body = await runtime.fetchText(`${host}/index.json`);
  return JSON.parse(body) as Manifest[];
}

export async function benchmarkHost(rounds: string): Promise<string> {
  return runtime.runBenchmark(rounds);
}

export function hostSummary(): { uptimeSeconds: number; registries: string[] } {
  return {
    uptimeSeconds: Math.round((Date.now() - startedAt) / 1000),
    registries: [...REGISTRY_HOSTS.keys()],
  };
}
