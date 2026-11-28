// Toy app for the Araxy benchmark. Test data: read, never run.
const store = require('./store');

const startedAt = Date.now();
const MAX_ATTEMPTS = 3;

function uptimeSeconds() {
  return Math.round((Date.now() - startedAt) / 1000);
}

function backoffDelay(attempt) {
  return Math.min(30000, 500 * 2 ** attempt);
}

function registerSubscription(topic, callbackUrl) {
  if (!topic || !callbackUrl) throw new Error('topic and callbackUrl are required');
  const id = store.saveSubscription(topic, callbackUrl);
  return { id, topic, callbackUrl };
}

function searchSubscriptions(topic) {
  return store.findSubscriptions(topic || '');
}

async function deliverWithRetry(subscriber, body) {
  for (let attempt = 0; attempt < MAX_ATTEMPTS; attempt += 1) {
    const status = await store.postJson(subscriber.callback_url, body).catch(() => 0);
    if (status >= 200 && status < 300) return 'delivered';
    await new Promise((resolve) => setTimeout(resolve, backoffDelay(attempt)));
  }
  return 'failed';
}

async function dispatchEvent(topic, payload) {
  const eventId = store.archiveEvent(topic, payload);
  const subscribers = store.subscribersFor(topic);
  const results = [];
  for (const subscriber of subscribers) {
    const outcome = await deliverWithRetry(subscriber, { eventId, topic, payload });
    store.recordDelivery(subscriber.id, eventId, outcome);
    results.push(outcome);
  }
  return results;
}

function deliveryHistory(status) {
  return store.findDeliveries(status || 'delivered');
}

function loadEventPayload(file) {
  if (!file) throw new Error('file is required');
  return store.readArchived(file);
}

function loadDeliveryLog(name) {
  if (!name) throw new Error('name is required');
  return store.readLog(name);
}

async function buildArchive(label) {
  const name = label || `events-${Date.now()}`;
  return store.packArchive(name);
}

async function pruneOldArchives(rawDays) {
  const days = Number.parseInt(String(rawDays), 10) || 30;
  return store.removeOlderThan(days);
}

module.exports = {
  uptimeSeconds, registerSubscription, searchSubscriptions, dispatchEvent, deliveryHistory,
  loadEventPayload, loadDeliveryLog, buildArchive, pruneOldArchives,
};
