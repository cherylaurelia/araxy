// Toy app for the Araxy benchmark. Test data: read, never run.
const express = require('express');
const path = require('path');
const fs = require('fs');
const sqlite3 = require('sqlite3');
const { escapeHtml, mergeDeep, formatDate } = require('./helpers');

const app = express();
const db = new sqlite3.Database(path.join(__dirname, 'blog.db'));
const UPLOAD_DIR = path.join(__dirname, 'uploads');
const THEME_DIR = path.resolve(__dirname, 'themes');
const LANDING_PAGES = { home: '/', archive: '/archive', about: '/about' };
const siteSettings = { title: 'My Blog', layout: { sidebar: true } };

app.use(express.json());
app.use(express.urlencoded({ extended: false }));

function listRecentPosts(req, res) {
  db.all('SELECT id, title, created_at FROM posts ORDER BY created_at DESC LIMIT 10', (err, rows) => {
    if (err) return res.status(500).send('Database error');
    res.json(rows.map((row) => ({ ...row, created_at: formatDate(row.created_at) })));
  });
}

function downloadAttachment(req, res) {
  const fileName = req.query.file;
  const filePath = path.join(UPLOAD_DIR, fileName);
  fs.readFile(filePath, (err, data) => {
    if (err) return res.status(404).send('Not found');
    res.type(path.extname(filePath)).send(data);
  });
}

function showPost(req, res) {
  db.get('SELECT id, title, body, author FROM posts WHERE id = ?', [req.params.id], (err, post) => {
    if (err || !post) return res.status(404).send('Post not found');
    res.json(post);
  });
}

function goToSection(req, res) {
  const section = req.query.section;
  const target = Object.hasOwn(LANDING_PAGES, section) ? LANDING_PAGES[section] : '/';
  res.redirect(target);
}

function previewComment(req, res) {
  const author = req.body.author || 'Anonymous';
  const text = req.body.text || '';
  res.send(`<div class="comment"><strong>${escapeHtml(author)}</strong><p>${text}</p></div>`);
}

function serveThemeAsset(req, res) {
  const requested = path.resolve(THEME_DIR, req.params.asset);
  if (!requested.startsWith(THEME_DIR + path.sep)) {
    return res.status(403).send('Forbidden');
  }
  res.sendFile(requested);
}

function updateSettings(req, res) {
  const changes = req.body;
  mergeDeep(siteSettings, changes);
  res.json(siteSettings);
}

function postsByAuthor(req, res) {
  const author = req.query.author;
  db.all(`SELECT id, title FROM posts WHERE author = '${author}' ORDER BY created_at DESC`, (err, rows) => {
    if (err) return res.status(500).send('Database error');
    res.json(rows);
  });
}

function authorProfile(req, res) {
  const name = req.query.name || '';
  res.send(`<h2>Posts by ${escapeHtml(name)}</h2><div id="posts"></div>`);
}

function logout(req, res) {
  const returnTo = req.query.returnTo || '/';
  res.clearCookie('session');
  res.redirect(returnTo);
}

app.get('/', listRecentPosts);
app.get('/posts/:id', showPost);
app.get('/posts', postsByAuthor);
app.post('/comments/preview', previewComment);
app.get('/authors', authorProfile);
app.get('/attachments', downloadAttachment);
app.get('/themes/:asset', serveThemeAsset);
app.get('/go', goToSection);
app.post('/logout', logout);
app.put('/settings', updateSettings);

app.listen(3000);
