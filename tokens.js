import { encrypt, decrypt } from './crypto.js';
import { refreshLongLived } from './threads.js';

const iso = (ms) => new Date(ms).toISOString();

export function saveToken(db, userId, accessToken, expiresInSec, scopes) {
  db.prepare(`
    INSERT INTO tokens (user_id, access_token_enc, expires_at, scopes, status, refreshed_at, last_error)
    VALUES (?, ?, ?, ?, 'active', datetime('now'), NULL)
    ON CONFLICT(user_id) DO UPDATE SET
      access_token_enc = excluded.access_token_enc,
      expires_at = excluded.expires_at,
      scopes = excluded.scopes,
      status = 'active',
      refreshed_at = datetime('now'),
      last_error = NULL
  `).run(userId, encrypt(accessToken), iso(Date.now() + expiresInSec * 1000), scopes || null);
}

// Єдине місце, де токен розшифровується (для пошуку/публікації на наступних етапах)
export function getToken(db, userId) {
  const row = db.prepare('SELECT * FROM tokens WHERE user_id = ?').get(userId);
  if (!row || row.status !== 'active' || Date.parse(row.expires_at) <= Date.now()) return null;
  return decrypt(row.access_token_enc);
}

// Оновлює токени, що спливають протягом daysBefore днів. Викликається за cron.
export async function refreshDueTokens(db, { daysBefore = 10, refresh = refreshLongLived, log = console } = {}) {
  const rows = db.prepare(`SELECT * FROM tokens WHERE status = 'active'`).all();
  const result = { refreshed: 0, failed: 0, expired: 0 };
  for (const t of rows) {
    const exp = Date.parse(t.expires_at);
    if (exp <= Date.now()) {
      db.prepare(`UPDATE tokens SET status='expired', last_error='Термін дії токена минув' WHERE user_id=?`).run(t.user_id);
      result.expired++;
      continue;
    }
    if (exp - Date.now() > daysBefore * 86400000) continue;
    try {
      const r = await refresh(decrypt(t.access_token_enc));
      saveToken(db, t.user_id, r.access_token, r.expires_in, t.scopes);
      result.refreshed++;
    } catch (e) {
      db.prepare('UPDATE tokens SET last_error=? WHERE user_id=?').run(e.message, t.user_id);
      log.error(`Не вдалося оновити токен user=${t.user_id}: ${e.message}`);
      result.failed++;
    }
  }
  return result;
}
