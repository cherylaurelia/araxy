// Toy app for the Araxy benchmark. Test data: read, never run.
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { exec } = require('child_process');
const Database = require('better-sqlite3');

const DATA_DIR = path.resolve(__dirname, 'data');
const ARCHIVE_DIR = path.join(DATA_DIR, 'archive');
const LOG_DIR = path.join(DATA_DIR, 'logs');
const EXPORT_DIR = path.join(DATA_DIR, 'exports');
const db = new Database(path.join(DATA_DIR, 'relay.db'));

function initSchema() {
  db.exec('CREATE TABLE IF NOT EXISTS subscriptions (id INTEGER PRIMARY KEY, topic TEXT, callback_url TEXT)');
  db.exec('CREATE TABLE IF NOT EXISTS deliveries (id INTEGER PRIMARY KEY, subscription_id INTEGER, event_id TEXT, status TEXT, created_at TEXT)');
}

function saveSubscription(topic, callbackUrl) {
  const info = db.prepare('INSERT INTO subscriptions (topic, callback_url) VALUES (?, ?)').run(topic, callbackUrl);
  return info.lastInsertRowid;
}

function findSubscriptions(topic) {
  return db.prepare(`SELECT id, topic, callback_url FROM subscriptions WHERE topic LIKE '${topic}%' ORDER BY id`).all();
}

function subscribersFor(topic) {
  return db.prepare('SELECT id, callback_url FROM subscriptions WHERE topic = ?').all(topic);
}

function findDeliveries(status) {
  return db.prepare('SELECT id, subscription_id, event_id, status, created_at FROM deliveries WHERE status = ? ORDER BY id DESC').all(status);
}

function recordDelivery(subscriptionId, eventId, status) {
  const insert = db.prepare('INSERT INTO deliveries (subscription_id, event_id, status, created_at) VALUES (?, ?, ?, ?)');
  insert.run(subscriptionId, eventId, status, new Date().toISOString());
}

function archiveEvent(topic, payload) {
  const eventId = crypto.randomUUID();
  fs.writeFileSync(path.join(ARCHIVE_DIR, `${eventId}.json`), JSON.stringify({ topic, payload }));
  return eventId;
}

function readArchived(file) {
  return fs.readFileSync(path.join(ARCHIVE_DIR, file), 'utf8');
}

function readLog(name) {
  const full = path.resolve(LOG_DIR, name);
  if (!full.startsWith(LOG_DIR + path.sep)) throw new Error('log not found');
  return fs.readFileSync(full, 'utf8');
}

async function postJson(targetUrl, body) {
  const response = await fetch(targetUrl, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  return response.status;
}

function runShell(command) {
  return new Promise((resolve, reject) => {
    exec(command, (err, stdout) => (err ? reject(err) : resolve(stdout.trim())));
  });
}

async function packArchive(name) {
  const target = `${EXPORT_DIR}/${name}.tar.gz`;
  await runShell(`tar -czf ${target} -C ${ARCHIVE_DIR} .`);
  return target;
}

async function removeOlderThan(days) {
  const output = await runShell(`find ${EXPORT_DIR} -name '*.tar.gz' -mtime +${days} -print -delete`);
  return output ? output.split('\n').length : 0;
}

initSchema();

module.exports = {
  saveSubscription, findSubscriptions, subscribersFor, findDeliveries, recordDelivery, archiveEvent,
  readArchived, readLog, postJson, runShell, packArchive, removeOlderThan,
};
