// Toy app for the Araxy benchmark. Test data: read, never run.
import type { Request, Response } from "express";
import * as manager from "./pluginManager";

export async function registerHandler(req: Request, res: Response): Promise<void> {
  const name = String(req.body.name);
  const entry = String(req.body.entry);
  const plugin = await manager.registerPlugin(name, entry);
  res.status(201).json({ id: plugin.id, name: plugin.name });
}

export async function runHandler(req: Request, res: Response): Promise<void> {
  const id = String(req.params.id);
  const output = await manager.launchPlugin(id);
  res.json({ output });
}

export async function assetHandler(req: Request, res: Response): Promise<void> {
  const file = String(req.query.file);
  const data = await manager.loadAsset(file);
  res.type("application/octet-stream").send(data);
}

export async function importHandler(req: Request, res: Response): Promise<void> {
  const manifestUrl = String(req.body.manifestUrl);
  const manifest = await manager.importManifest(manifestUrl);
  res.json(manifest);
}

export async function filterHandler(req: Request, res: Response): Promise<void> {
  const rule = String(req.query.where);
  const matches = await manager.filterPlugins(rule);
  res.json(matches);
}

export async function docsHandler(req: Request, res: Response): Promise<void> {
  const page = String(req.query.page);
  const text = await manager.loadDoc(page);
  res.type("text/plain").send(text);
}

export async function syncHandler(req: Request, res: Response): Promise<void> {
  const registry = String(req.body.registry);
  const index = await manager.syncRegistry(registry);
  res.json(index);
}

export async function benchHandler(req: Request, res: Response): Promise<void> {
  const rounds = String(req.query.rounds);
  const report = await manager.benchmarkHost(rounds);
  res.json({ report });
}

export async function statusHandler(_req: Request, res: Response): Promise<void> {
  res.json(manager.hostSummary());
}
