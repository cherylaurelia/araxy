// Toy app for the Araxy benchmark. Test data: read, never run.
import { exec } from "node:child_process";
import { randomUUID } from "node:crypto";
import { promises as fs } from "node:fs";
import * as path from "node:path";
import { promisify } from "node:util";

const run = promisify(exec);

const DATA_ROOT = path.resolve("data");
const ASSET_ROOT = path.join(DATA_ROOT, "assets");
const DOCS_ROOT = path.join(DATA_ROOT, "docs");
const PLUGIN_FILE = path.join(DATA_ROOT, "plugins.json");

export interface PluginRecord {
  id: string;
  name: string;
  entry: string;
  createdAt: string;
}

export function newPluginId(): string {
  return randomUUID();
}

export async function listPlugins(): Promise<PluginRecord[]> {
  try {
    const raw = await fs.readFile(PLUGIN_FILE, "utf8");
    return JSON.parse(raw) as PluginRecord[];
  } catch {
    return [];
  }
}

export async function savePlugin(record: PluginRecord): Promise<void> {
  const plugins = await listPlugins();
  plugins.push(record);
  await fs.writeFile(PLUGIN_FILE, JSON.stringify(plugins, null, 2));
}

export async function startProcess(record: PluginRecord): Promise<string> {
  const { stdout } = await run(`node ${record.entry} --plugin-id ${record.id}`, { timeout: 30_000 });
  return stdout;
}

export async function readAsset(file: string): Promise<Buffer> {
  return fs.readFile(path.join(ASSET_ROOT, file));
}

export async function readDoc(file: string): Promise<string> {
  const target = path.resolve(DOCS_ROOT, file);
  if (!target.startsWith(DOCS_ROOT + path.sep)) throw new Error("document not found");
  return fs.readFile(target, "utf8");
}

export async function fetchText(url: string): Promise<string> {
  const response = await fetch(url);
  if (!response.ok) {
    throw new Error(`request failed with status ${response.status}`);
  }
  return response.text();
}

export function compileRule(rule: string): (plugin: PluginRecord) => boolean {
  return new Function("plugin", `return (${rule});`) as (plugin: PluginRecord) => boolean;
}

export async function runBenchmark(rounds: string): Promise<string> {
  const count = Math.min(Number.parseInt(rounds, 10) || 1, 50);
  const { stdout } = await run(`node tools/bench.js --rounds ${count}`, { timeout: 60_000 });
  return stdout;
}
