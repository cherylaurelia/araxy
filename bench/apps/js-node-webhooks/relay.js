// Toy app for the Araxy benchmark. Test data: read, never run.
const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const { exec } = require('child_process');

const ARCHIVE_DIR = path.resolve(__dirname, 'archive');
const recent = [];

function readJson(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', (chunk) => { raw += chunk; });
    req.on('end', () => { try { resolve(raw ? JSON.parse(raw) : {}); } catch (err) { reject(err); } });
  });
}

function send(res, status, body) {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(body));
}

function downloadArchive(req, res) {
  const name = new URL(req.url, 'http://localhost').searchParams.get('file') || '';
  const file = path.resolve(ARCHIVE_DIR, name);
  if (!file.startsWith(ARCHIVE_DIR + path.sep)) return send(res, 403, { error: 'forbidden' });
  fs.createReadStream(file).on('error', () => send(res, 404, { error: 'not found' })).pipe(res);
}

function defaultHeaders() {
  return { 'Content-Type': 'application/json', 'User-Agent': 'webhook-relay/1.4' };
}

async function runLocalHook(req, res) {
  const { hook, event } = await readJson(req);
  exec(`sh hooks/${hook}.sh ${event}`, { timeout: 10000 }, (err, stdout) => {
    if (err) return send(res, 500, { error: 'hook failed' });
    send(res, 200, { output: stdout.trim() });
  });
}

function deliver(target, payload) {
  const url = new URL(target);
  const client = url.protocol === 'https:' ? https : http;
  return new Promise((resolve, reject) => {
    const req = client.request(url, { method: 'POST', headers: defaultHeaders() }, (res) => { res.resume(); resolve(res.statusCode); });
    req.on('error', reject);
    req.end(JSON.stringify(payload));
  });
}

function searchEvents(req, res) {
  const term = new URL(req.url, 'http://localhost').searchParams.get('q') || '';
  const escaped = term.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const matcher = new RegExp(escaped, 'i');
  send(res, 200, recent.filter((entry) => matcher.test(entry.event)));
}

module.exports = { readJson, send, deliver, recent, downloadArchive, runLocalHook, searchEvents };
