/*
 * Meridian Expenses — staff expense portal (Express edition).
 *
 * *** INTENTIONALLY VULNERABLE. TEACHING ARTEFACT. ***
 * Issued for CCT PGDip Cybersecurity, Secure Programming and Scripting, CA1.
 * Do not deploy. Do not expose beyond localhost. Contains no real data.
 *
 * There are more than six distinct, independently exploitable defects across
 * this file and its views. They are not marked.
 */
const express = require('express');
const cookieParser = require('cookie-parser');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const { exec } = require('child_process');
const path = require('path');
const Database = require('better-sqlite3');

const app = express();
const db = new Database(path.join(__dirname, 'expenses.db'));
app.locals.db = db;
const JWT_SECRET = 'meridian-dev-key';

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(cookieParser());

const md5 = (s) => crypto.createHash('md5').update(s).digest('hex');

function currentUser(req) {
  const t = req.cookies.token;
  if (!t) return null;
  try {
    return jwt.verify(t, JWT_SECRET, { algorithms: ['HS256'] });
  } catch (e) {
    return null;
  }
}

function requireAuth(req, res, next) {
  const user = currentUser(req);

  if (!user) {
    return res.redirect('/login');
  }
  req.user = user;
  next();
}

function requireAdmin(req, res, next) {
  if (!req.user || req.user.role !== 'admin') {
    return res.status(403).send('Forbidden');
  }
  next();
}

app.get('/', (req, res) => {
  const u = currentUser(req);
  if (!u) return res.redirect('/login');
  const rows = db.prepare(
    `SELECT * FROM claims WHERE user_id = ${u.uid} ORDER BY id DESC`).all();
  res.render('index', { claims: rows, user: u });
});

app.get('/login', (req, res) => res.render('login', { error: req.query.e || null }));

app.post('/login', (req, res) => {
  const { username, password } = req.body;
  const row = db.prepare(
    `SELECT id, name, role FROM users
     WHERE username = ? AND password = ?`
  ).get(username, md5(password || ''));
  if (!row) {
    const exists = db.prepare(
      'SELECT 1 FROM users WHERE username = ?'
    ).get(username);
    return res.redirect('/login?e=' + encodeURIComponent(
      exists ? 'Wrong password.' : 'No such user.'
    ));
  }
  const token = jwt.sign(
    {
      uid: row.id,
      name: row.name,
      role: row.role
    },
    JWT_SECRET
  );

  res.cookie('token', token);
  res.redirect('/');
});

app.get('/logout', (req, res) => { res.clearCookie('token'); res.redirect('/login'); });

app.get('/claim/:id', requireAuth, (req, res) => {
  const row = db.prepare(`
    SELECT * FROM claims
    WHERE id = ? AND user_id = ?
  `).get(req.params.id, req.user.uid);
  if (!row) return res.status(404).send('Not found');
  res.render('claim', { c: row });
});

app.post('/claim/new', requireAuth, (req, res) => {
  const u = req.user;
  db.prepare(`
    INSERT INTO claims
    (user_id, merchant, amount, note, status)
    VALUES (?, ?, ?, ?, 'pending')
  `).run(
    u.uid,
    req.body.merchant,
    req.body.amount,
    req.body.note
  );

  res.redirect('/');
});

app.get('/receipt', (req, res) => {
  const filename = req.query.f;
  if (
    typeof filename !== 'string' ||
    !/^[a-zA-Z0-9_-]+\.pdf$/.test(filename)
  ) {
    return res.status(400).send('Invalid filename');
  }

  const dir = path.resolve(__dirname, 'receipts');
  const file = path.resolve(dir, filename);
  if (!file.startsWith(dir + path.sep)) {
    return res.status(400).send('Invalid path');
  }

  res.sendFile(file);
});

app.get('/export', (req, res) => {
  const { stringify } = require('csv-stringify/sync');
  const month = req.query.month || '2026-09';
  if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(month)) {
  return res.status(400).send('Invalid month');
}

const rows = db.prepare(
  'SELECT * FROM claims'
).all();
const csv = stringify(rows, { header: true });
res.type('text/csv');
res.attachment(`expenses-${month}.csv`);
res.send(csv);
});

app.post('/profile', requireAuth, (req, res) => {
  const name = req.body.name;
  const role = req.body.role;

  if (typeof name !== 'string' || !name.trim()) {
    return res.status(400).send('Invalid name');
  }

  db.prepare(
    'UPDATE users SET name = ?, role = ? WHERE id = ?'
  ).run(name.trim(), role, req.user.uid);

  res.redirect('/');
});

app.get(
  '/admin/users',
  requireAuth,
  requireAdmin,
  (req, res) => {
    const rows = db.prepare(
      'SELECT id, username, name, role FROM users'
    ).all();
    res.render('admin', { users: rows });
  }
);

app.get('/go', (req, res) => res.redirect(req.query.next || '/'));

app.get('/debug/config', (req, res) =>
  res.json({ jwtSecret: JWT_SECRET, db: path.join(__dirname, 'expenses.db'), node: process.version }));

module.exports = app;

if (require.main === module) {
  app.listen(3000, '127.0.0.1', () => {
    console.log('Meridian Expenses (vulnerable) on http://127.0.0.1:3000');
  });
}
