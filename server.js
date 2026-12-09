import 'dotenv/config';
import express from 'express';
import cookieSession from 'cookie-session';
import cron from 'node-cron';
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { openDb } from './db.js';
import * as threads from './threads.js';
import { saveToken, refreshDueTokens } from './tokens.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const allowed = () =>
  (process.env.ALLOWED_USERNAMES || '')
    .split(',').map((s) => s.trim().replace(/^@/, '').toLowerCase()).filter(Boolean);

export function createApp(db) {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '100kb' }));
  app.use(cookieSession({
    name: 'tm_session',
    secret: process.env.SESSION_SECRET,
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    maxAge: 7 * 86400000,
  }));

  // Мутації приймаємо лише як JSON (cross-site форми так не відправити)
  app.use('/api', (req, res, next) => {
    // DELETE у браузері не можна відправити з чужої форми, тому JSON вимагаємо лише для запитів із тілом
    if (['POST', 'PUT', 'PATCH'].includes(req.method) && !req.is('application/json')) {
      return res.status(415).json({ error: 'Потрібен Content-Type: application/json' });
    }
    next();
  });

  const needUser = (req, res, next) => {
    if (!req.session?.userId) return res.status(401).json({ error: 'Потрібен вхід' });
    next();
  };

  app.get('/health', (_req, res) => res.json({ ok: true }));

  // ---------- Вхід через Threads ----------
  app.get('/auth/login', (req, res) => {
    const state = crypto.randomBytes(16).toString('hex');
    req.session.oauthState = state;
    res.redirect(threads.authorizeUrl(state));
  });

  app.get('/auth/callback', async (req, res) => {
    const { code, state, error, error_description } = req.query;
    const fail = (msg) => res.redirect('/?error=' + encodeURIComponent(msg));
    if (error) return fail(error_description || 'Вхід скасовано');
    if (!code || !state || state !== req.session.oauthState) return fail('Недійсний стан входу, спробуйте ще раз');
    req.session.oauthState = null;
    try {
      const short = await threads.exchangeCode(String(code));
      const long = await threads.toLongLived(short.access_token);
      const profile = await threads.getProfile(long.access_token);

      if (!allowed().includes(String(profile.username).toLowerCase())) {
        return fail(`@${profile.username} немає в списку дозволених. Зверніться до адміністратора.`);
      }
      const tx = db.transaction(() => {
        db.prepare(`
          INSERT INTO users (threads_user_id, username, name, last_login_at)
          VALUES (?, ?, ?, datetime('now'))
          ON CONFLICT(threads_user_id) DO UPDATE SET
            username = excluded.username, name = excluded.name, last_login_at = datetime('now')
        `).run(String(profile.id), profile.username, profile.name || null);
        const user = db.prepare('SELECT id FROM users WHERE threads_user_id = ?').get(String(profile.id));
        db.prepare('INSERT OR IGNORE INTO settings (user_id) VALUES (?)').run(user.id);
        saveToken(db, user.id, long.access_token, long.expires_in, process.env.THREADS_SCOPES);
        return user.id;
      });
      req.session.userId = tx();
      res.redirect('/');
    } catch (e) {
      console.error('OAuth callback error:', e.message);
      fail('Помилка входу через Threads: ' + e.message);
    }
  });

  app.post('/auth/logout', (req, res) => { req.session = null; res.json({ ok: true }); });

  // ---------- Профіль ----------
  app.get('/api/me', needUser, (req, res) => {
    const u = db.prepare('SELECT id, username, name FROM users WHERE id = ?').get(req.session.userId);
    if (!u) { req.session = null; return res.status(401).json({ error: 'Потрібен вхід' }); }
    const t = db.prepare('SELECT status, expires_at, last_error FROM tokens WHERE user_id = ?').get(u.id);
    res.json({ user: u, token: t || null });
  });

  // ---------- Пошукові запити (лише свої) ----------
  app.get('/api/queries', needUser, (req, res) => {
    res.json(db.prepare('SELECT id, text, kind, active FROM queries WHERE user_id = ? ORDER BY id').all(req.session.userId));
  });

  app.post('/api/queries', needUser, (req, res) => {
    const text = String(req.body.text || '').trim();
    const kind = req.body.kind === 'TAG' ? 'TAG' : 'KEYWORD';
    if (!text || text.length > 100) return res.status(400).json({ error: 'Запит: від 1 до 100 символів' });
    const clean = kind === 'TAG' ? text.replace(/^#/, '') : text;
    try {
      const r = db.prepare('INSERT INTO queries (user_id, text, kind) VALUES (?, ?, ?)').run(req.session.userId, clean, kind);
      res.status(201).json({ id: r.lastInsertRowid, text: clean, kind, active: 1 });
    } catch (e) {
      if (String(e.message).includes('UNIQUE')) return res.status(409).json({ error: 'Такий запит уже є' });
      throw e;
    }
  });

  app.patch('/api/queries/:id', needUser, (req, res) => {
    const row = db.prepare('SELECT * FROM queries WHERE id = ? AND user_id = ?').get(req.params.id, req.session.userId);
    if (!row) return res.status(404).json({ error: 'Не знайдено' });
    const text = req.body.text !== undefined ? String(req.body.text).trim() : row.text;
    const active = req.body.active !== undefined ? (req.body.active ? 1 : 0) : row.active;
    if (!text || text.length > 100) return res.status(400).json({ error: 'Запит: від 1 до 100 символів' });
    try {
      db.prepare('UPDATE queries SET text = ?, active = ? WHERE id = ?').run(text, active, row.id);
    } catch (e) {
      if (String(e.message).includes('UNIQUE')) return res.status(409).json({ error: 'Такий запит уже є' });
      throw e;
    }
    res.json({ id: row.id, text, kind: row.kind, active });
  });

  app.delete('/api/queries/:id', needUser, (req, res) => {
    const r = db.prepare('DELETE FROM queries WHERE id = ? AND user_id = ?').run(req.params.id, req.session.userId);
    if (!r.changes) return res.status(404).json({ error: 'Не знайдено' });
    res.json({ ok: true });
  });

  // ---------- Налаштування (лише свої) ----------
  const readSettings = (userId) => {
    const s = db.prepare('SELECT * FROM settings WHERE user_id = ?').get(userId);
    return {
      negative_words: JSON.parse(s.negative_words),
      relevance_criteria: s.relevance_criteria,
      tone_of_voice: s.tone_of_voice,
      runs_per_day: s.runs_per_day,
    };
  };

  app.get('/api/settings', needUser, (req, res) => res.json(readSettings(req.session.userId)));

  app.put('/api/settings', needUser, (req, res) => {
    const cur = readSettings(req.session.userId);
    const b = req.body;
    let neg = b.negative_words ?? cur.negative_words;
    if (typeof neg === 'string') neg = neg.split(/[,\n]/);
    if (!Array.isArray(neg)) return res.status(400).json({ error: 'negative_words має бути списком' });
    neg = [...new Set(neg.map((w) => String(w).trim()).filter(Boolean))].slice(0, 200);
    const runs = b.runs_per_day === undefined ? cur.runs_per_day : Number(b.runs_per_day);
    if (!Number.isInteger(runs) || runs < 1 || runs > 24) return res.status(400).json({ error: 'runs_per_day: ціле від 1 до 24' });
    const rel = String(b.relevance_criteria ?? cur.relevance_criteria).slice(0, 4000);
    const tone = String(b.tone_of_voice ?? cur.tone_of_voice).slice(0, 4000);
    db.prepare('UPDATE settings SET negative_words=?, relevance_criteria=?, tone_of_voice=?, runs_per_day=? WHERE user_id=?')
      .run(JSON.stringify(neg), rel, tone, runs, req.session.userId);
    res.json(readSettings(req.session.userId));
  });

  app.use(express.static(path.join(__dirname, '..', 'public')));
  return app;
}

// ---------- Запуск ----------
if (process.argv[1] === fileURLToPath(import.meta.url)) {
  for (const k of ['THREADS_APP_ID', 'THREADS_APP_SECRET', 'THREADS_REDIRECT_URI', 'SESSION_SECRET', 'TOKEN_ENCRYPTION_KEY']) {
    if (!process.env[k]) { console.error(`Не задано ${k} (див. .env.example)`); process.exit(1); }
  }
  const db = openDb(process.env.DB_PATH || './data/app.db');
  const app = createApp(db);
  // Щодня о 03:15 продовжуємо токени, що спливають
  cron.schedule('15 3 * * *', () => refreshDueTokens(db).then((r) => console.log('Token refresh:', r)));
  const port = process.env.PORT || 3000;
  app.listen(port, () => console.log(`Threads Monitor: http://localhost:${port}`));
}
