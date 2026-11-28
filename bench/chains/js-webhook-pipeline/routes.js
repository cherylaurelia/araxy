// Toy app for the Araxy benchmark. Test data: read, never run.
const express = require('express');
const relay = require('./relayService');

const app = express();
app.use(express.json());

function createSubscription(req, res) {
  const topic = req.body.topic;
  const callbackUrl = req.body.callbackUrl;
  const created = relay.registerSubscription(topic, callbackUrl);
  res.status(201).json(created);
}

function listSubscriptions(req, res) {
  const topic = req.query.topic;
  res.json(relay.searchSubscriptions(topic));
}

async function receiveEvent(req, res) {
  const { topic, payload } = req.body;
  const results = await relay.dispatchEvent(topic, payload);
  res.status(202).json({ attempted: results.length });
}

function listDeliveries(req, res) {
  const status = req.query.status;
  res.json(relay.deliveryHistory(status));
}

function getEventPayload(req, res) {
  const file = req.query.file;
  res.type('application/json').send(relay.loadEventPayload(file));
}

function getDeliveryLog(req, res) {
  const name = req.query.name;
  res.type('text/plain').send(relay.loadDeliveryLog(name));
}

async function createArchive(req, res) {
  const label = req.body.label;
  const location = await relay.buildArchive(label);
  res.status(201).json({ location });
}

async function pruneArchives(req, res) {
  const olderThanDays = req.body.olderThanDays;
  const removed = await relay.pruneOldArchives(olderThanDays);
  res.json({ removed });
}

function healthCheck(req, res) {
  res.json({ status: 'ok', uptime: relay.uptimeSeconds() });
}

app.post('/subscriptions', createSubscription);
app.get('/subscriptions', listSubscriptions);
app.post('/events', receiveEvent);
app.get('/events/payload', getEventPayload);
app.get('/deliveries', listDeliveries);
app.get('/deliveries/log', getDeliveryLog);
app.post('/archives', createArchive);
app.post('/archives/prune', pruneArchives);
app.get('/health', healthCheck);

module.exports = app;
