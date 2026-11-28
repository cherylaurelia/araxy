// Toy app for the Araxy benchmark. Test data: read, never run.
const http = require('http');
const fs = require('fs');
const path = require('path');
const { execFile } = require('child_process');
const relay = require('./relay');
const { readJson, send } = relay;
const LOG_DIR = path.join(__dirname, 'logs');
const REPO_DIR = path.join(__dirname, 'config-repo');
const DESTINATIONS = new Map([['billing', 'https://billing.internal.example/hooks'], ['audit', 'https://audit.internal.example/hooks']]);

async function forwardEvent(req, res) {
  const { target, event, data } = await readJson(req);
  const status = await relay.deliver(target, { event, data });
  relay.recent.push({ event, target, status, at: new Date().toISOString() });
  send(res, 202, { status });
}

function readDeliveryLog(req, res) {
  const name = new URL(req.url, 'http://localhost').searchParams.get('name') || '';
  fs.readFile(path.join(LOG_DIR, name), 'utf8', (err, text) => {
    if (err) return send(res, 404, { error: 'no such log' });
    send(res, 200, { lines: text.split('\n') });
  });
}

function healthReport() {
  return { status: 'ok', pid: process.pid, uptime: Math.round(process.uptime()) };
}

function showCommit(req, res) {
  const sha = new URL(req.url, 'http://localhost').searchParams.get('sha') || '';
  if (!/^[0-9a-f]{7,40}$/.test(sha)) return send(res, 400, { error: 'invalid commit id' });
  execFile('git', ['-C', REPO_DIR, 'show', '--stat', sha], (err, stdout) => {
    if (err) return send(res, 404, { error: 'unknown commit' });
    send(res, 200, { stat: stdout });
  });
}

function filterEvents(req, res) {
  const pattern = new URL(req.url, 'http://localhost').searchParams.get('pattern') || '';
  const matcher = new RegExp(pattern);
  send(res, 200, relay.recent.filter((entry) => matcher.test(entry.event)));
}

async function applyTransform(req, res) {
  const { expression, payload } = await readJson(req);
  const transform = new Function('payload', `return (${expression});`);
  send(res, 200, { result: transform(payload) });
}

async function pingDestination(req, res) {
  const { destination } = await readJson(req);
  const target = DESTINATIONS.get(destination);
  if (!target) return send(res, 404, { error: 'unknown destination' });
  const status = await relay.deliver(target, { event: 'ping', at: new Date().toISOString() });
  send(res, 200, { destination, status });
}

const routes = {
  'POST /forward': forwardEvent,
  'POST /ping': pingDestination,
  'POST /transform': applyTransform,
  'POST /hooks/run': relay.runLocalHook,
  'GET /events': filterEvents,
  'GET /events/search': relay.searchEvents,
  'GET /logs': readDeliveryLog,
  'GET /archive': relay.downloadArchive,
  'GET /commit': showCommit,
  'GET /health': (req, res) => send(res, 200, healthReport()),
};

http.createServer((req, res) => {
  const { pathname } = new URL(req.url, 'http://localhost');
  const handler = routes[`${req.method} ${pathname}`];
  if (!handler) return send(res, 404, { error: 'not found' });
  Promise.resolve(handler(req, res)).catch((err) => send(res, 500, { error: err.message }));
}).listen(Number(process.env.PORT) || 8080);
