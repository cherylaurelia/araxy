// Toy app for the Araxy benchmark. Test data: read, never run.
import type { Request, Response } from "express";
import type { IncomingMessage } from "node:http";
import type { Duplex } from "node:stream";
import { exec, execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { promises as fs } from "node:fs";
import path from "node:path";
import { promisify } from "node:util";
import { SERVICE_URLS, readSpecFile } from "./upstream";

const execAsync = promisify(exec);
const execFileAsync = promisify(execFile);
const ASSET_ROOT = path.resolve(__dirname, "public");
const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

const RULE_TEMPLATES: Record<string, string> = {
  internalOnly: "return String(ctx.ip).startsWith('10.');",
  hasApiKey: "return Boolean(ctx.headers['x-api-key']);",
  jsonBody: "return ctx.contentType === 'application/json';",
};

export async function proxyRequest(req: Request, res: Response): Promise<void> {
  const target = String(req.query.url);
  const upstream = await fetch(target, { headers: { "x-forwarded-by": "gateway" } });
  res.status(upstream.status).type(upstream.headers.get("content-type") ?? "text/plain");
  res.send(await upstream.text());
}

export async function runNamedRule(req: Request, res: Response): Promise<void> {
  const name = String(req.body.rule);
  if (!Object.hasOwn(RULE_TEMPLATES, name)) {
    res.status(400).json({ error: "unknown rule" });
    return;
  }
  const rule = new Function("ctx", RULE_TEMPLATES[name]);
  const ctx = { ip: req.ip, headers: req.headers, contentType: req.get("content-type") };
  res.json({ rule: name, matched: Boolean(rule(ctx)) });
}

export async function pingHost(req: Request, res: Response): Promise<void> {
  const host = req.body.host;
  const { stdout } = await execAsync(`ping -c 3 ${host}`);
  res.type("text/plain").send(stdout);
}

export async function serveAsset(req: Request, res: Response): Promise<void> {
  const filePath = path.resolve(ASSET_ROOT, String(req.query.file));
  if (!filePath.startsWith(ASSET_ROOT + path.sep)) {
    res.status(403).end();
    return;
  }
  res.type(path.extname(filePath)).send(await fs.readFile(filePath));
}

export async function evaluateRule(req: Request, res: Response): Promise<void> {
  const condition = String(req.body.condition);
  const rule = new Function("ctx", `return (${condition});`);
  const ctx = { ip: req.ip, headers: req.headers, contentType: req.get("content-type") };
  res.json({ matched: Boolean(rule(ctx)) });
}

export async function checkService(req: Request, res: Response): Promise<void> {
  const base = SERVICE_URLS.get(String(req.params.service));
  if (!base) {
    res.status(404).json({ error: "unknown service" });
    return;
  }
  const upstream = await fetch(`${base}/healthz`);
  res.status(upstream.ok ? 200 : 502).json({ healthy: upstream.ok });
}

export async function getSpec(req: Request, res: Response): Promise<void> {
  const spec = await readSpecFile(String(req.query.name));
  res.type("text/yaml").send(spec);
}

export async function traceRoute(req: Request, res: Response): Promise<void> {
  const host = String(req.query.host);
  const { stdout } = await execFileAsync("traceroute", ["-m", "8", "--", host]);
  res.type("text/plain").send(stdout);
}

export async function handleUpgrade(req: IncomingMessage, socket: Duplex): Promise<void> {
  const url = new URL(req.url ?? "/", "http://gateway.local");
  const protocol = url.searchParams.get("protocol") ?? "json";
  const key = String(req.headers["sec-websocket-key"]);
  const accept = createHash("sha1").update(key + WS_GUID).digest("base64");
  socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\nSec-WebSocket-Protocol: ${protocol}\r\n\r\n`);
}
