// A deliberately vulnerable toy shop API: a held-out test fixture for Araxy. It is read, never run.
const { execFile } = require("child_process");
const { makeThumb } = require("./thumbs");

const PARTNERS = ["https://pay.example.com", "https://docs.example.com"];

function escapeHtml(text) {
  return String(text).replace(/[&<>"']/g, (ch) => "&#" + ch.charCodeAt(0) + ";");
}

function search(req, res) {
  const term = req.query.q;
  res.send("<h1>Results for " + term + "</h1>");
}

function searchSafe(req, res) {
  const term = req.query.q;
  res.send("<h1>Results for " + escapeHtml(term) + "</h1>");
}

function leave(req, res) {
  const next = req.query.next;
  res.redirect(next);
}

function leaveSafe(req, res) {
  const next = req.query.next;
  if (!PARTNERS.includes(next)) {
    return res.status(400).send("unknown destination");
  }
  res.redirect(next);
}

async function preview(req, res) {
  const target = req.body.url;
  const page = await fetch(target);
  res.send(await page.text());
}

function discount(req, res) {
  const formula = req.body.formula;
  const price = eval(formula);
  res.json({ price });
}

function discountSafe(req, res) {
  const percent = Number(req.body.percent);
  if (!Number.isFinite(percent) || percent < 0 || percent > 90) {
    return res.status(400).send("bad percent");
  }
  res.json({ price: 100 - percent });
}

function thumbnail(req, res) {
  const name = req.query.name;
  makeThumb(name, (err, out) => res.send(out));
}

function version(req, res) {
  execFile("git", ["describe", "--tags"], (err, out) => res.send(out));
}

module.exports = { search, searchSafe, leave, leaveSafe, preview, discount, discountSafe, thumbnail, version };
