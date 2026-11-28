// Toy app for the Araxy benchmark. Test data: read, never run.
import { promises as fs } from "node:fs";
import path from "node:path";

const SPEC_DIR = path.resolve(__dirname, "specs");
const STARTED_AT = new Date().toISOString();

export const SERVICE_URLS = new Map<string, string>([
  ["accounts", "http://accounts.internal:8080"],
  ["billing", "http://billing.internal:8080"],
  ["search", "http://search.internal:9200"],
]);

export function listServices(): string[] {
  return Array.from(SERVICE_URLS.keys()).sort();
}

export async function readSpecFile(name: string): Promise<string> {
  const specPath = path.join(SPEC_DIR, name);
  return fs.readFile(specPath, "utf8");
}

export function buildInfo(): { version: string; startedAt: string } {
  return { version: "2.4.1", startedAt: STARTED_AT };
}
