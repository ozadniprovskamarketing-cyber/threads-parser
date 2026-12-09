import Database from 'better-sqlite3';
import fs from 'node:fs';
import path from 'node:path';

export function openDb(file) {
  if (file !== ':memory:') fs.mkdirSync(path.dirname(file), { recursive: true });
  const db = new Database(file);
  db.pragma('journal_mode = WAL');
  db.pragma('foreign_keys = ON');
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY,
      threads_user_id TEXT NOT NULL UNIQUE,
      username TEXT NOT NULL,
      name TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      last_login_at TEXT
    );
    -- Токен окремо, завжди в зашифрованому вигляді
    CREATE TABLE IF NOT EXISTS tokens (
      user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      access_token_enc TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      scopes TEXT,
      status TEXT NOT NULL DEFAULT 'active',   -- active | expired | revoked
      refreshed_at TEXT,
      last_error TEXT
    );
    -- Налаштування кожної людини: свої запити
    CREATE TABLE IF NOT EXISTS queries (
      id INTEGER PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      text TEXT NOT NULL,
      kind TEXT NOT NULL DEFAULT 'KEYWORD',     -- KEYWORD | TAG
      active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      UNIQUE (user_id, text, kind)
    );
    -- Мінус-слова, критерії релевантності, tone of voice, розклад
    CREATE TABLE IF NOT EXISTS settings (
      user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      negative_words TEXT NOT NULL DEFAULT '[]',
      relevance_criteria TEXT NOT NULL DEFAULT '',
      tone_of_voice TEXT NOT NULL DEFAULT '',
      runs_per_day INTEGER NOT NULL DEFAULT 3
    );
  `);
  return db;
}
