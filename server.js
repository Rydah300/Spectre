// server.js
'use strict';

const express = require('express');
const rateLimit = require('express-rate-limit');
const path = require('path');
const { buildCrypted } = require('./crypter');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json({ limit: '4kb' }));
app.use(express.static(path.join(__dirname, 'public')));

const limiter = rateLimit({
  windowMs: 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false
});

app.post('/api/crypt', limiter, (req, res) => {
  try {
    const { url } = req.body || {};
    const code = buildCrypted(url);
    res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="crypted.js"');
    res.send(code);
  } catch (err) {
    res.status(400).json({ error: err.message || 'bad request' });
  }
});

app.get('/health', (_req, res) => res.json({ ok: true }));

app.listen(PORT, () => console.log(`crypter up on :${PORT}`));
