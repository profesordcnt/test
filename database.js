const Database = require('better-sqlite3');
const fs = require('fs');
const path = require('path');

const dataDir = path.join(__dirname, 'data');
fs.mkdirSync(dataDir, { recursive: true });

const db = new Database(path.join(dataDir, 'iptv.db'));
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');
db.pragma('busy_timeout = 10000');
db.pragma('synchronous = NORMAL');

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL COLLATE NOCASE UNIQUE,
  password TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('admin','user')),
  is_approved INTEGER NOT NULL DEFAULT 0 CHECK(is_approved IN (0,1)),
  is_active INTEGER NOT NULL DEFAULT 1 CHECK(is_active IN (0,1)),
  token_version INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS channels (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  logo TEXT NOT NULL DEFAULT '',
  group_title TEXT NOT NULL DEFAULT 'Genel',
  url TEXT NOT NULL,
  tvg_id TEXT NOT NULL DEFAULT '',
  tvg_name TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS favorites (
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  channel_id INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY(user_id, channel_id)
);

CREATE TABLE IF NOT EXISTS watch_history (
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  channel_id INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
  watched_at TEXT NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY(user_id, channel_id)
);

CREATE TABLE IF NOT EXISTS epg_programs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  channel_id INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  start_at TEXT NOT NULL,
  stop_at TEXT NOT NULL,
  category TEXT NOT NULL DEFAULT '',
  UNIQUE(channel_id, start_at, title)
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  actor_id INTEGER,
  actor_name TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL,
  details TEXT NOT NULL DEFAULT '',
  ip TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_channels_group ON channels(group_title);
CREATE INDEX IF NOT EXISTS idx_channels_name ON channels(name);
CREATE INDEX IF NOT EXISTS idx_epg_channel_time ON epg_programs(channel_id, start_at, stop_at);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at);
`);

function ensureColumn(table, column, definition) {
  const columns = db.prepare(`PRAGMA table_info(${table})`).all();
  if (!columns.some(c => c.name === column)) db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
}

// Eski Nova sürümlerinden güvenli şema yükseltmesi.
ensureColumn('users', 'is_active', 'INTEGER NOT NULL DEFAULT 1');
ensureColumn('users', 'token_version', 'INTEGER NOT NULL DEFAULT 0');
ensureColumn('users', 'last_login_at', 'TEXT');
ensureColumn('channels', 'tvg_id', "TEXT NOT NULL DEFAULT ''");
ensureColumn('channels', 'tvg_name', "TEXT NOT NULL DEFAULT ''");
ensureColumn('channels', 'created_at', "TEXT NOT NULL DEFAULT (datetime('now'))");
ensureColumn('channels', 'updated_at', "TEXT NOT NULL DEFAULT (datetime('now'))");
// 3.0: yayın türü, kanal başına başlıklar, DRM ve sağlık bilgisi
ensureColumn('channels', 'stream_type', "TEXT NOT NULL DEFAULT 'auto'");
ensureColumn('channels', 'user_agent', "TEXT NOT NULL DEFAULT ''");
ensureColumn('channels', 'referer', "TEXT NOT NULL DEFAULT ''");
ensureColumn('channels', 'drm_type', "TEXT NOT NULL DEFAULT ''");
ensureColumn('channels', 'drm_key', "TEXT NOT NULL DEFAULT ''");
ensureColumn('channels', 'license_url', "TEXT NOT NULL DEFAULT ''");
ensureColumn('channels', 'health', "TEXT NOT NULL DEFAULT 'unknown'");
ensureColumn('channels', 'health_at', 'TEXT');
ensureColumn('channels', 'health_ms', 'INTEGER');
ensureColumn('channels', 'health_note', "TEXT NOT NULL DEFAULT ''");
ensureColumn('users', 'note', "TEXT NOT NULL DEFAULT ''");

const getSetting = db.prepare('SELECT value FROM settings WHERE key = ?');
const setSetting = db.prepare(`
  INSERT INTO settings(key,value) VALUES(?,?)
  ON CONFLICT(key) DO UPDATE SET value=excluded.value
`);

if (!getSetting.get('is_installed')) setSetting.run('is_installed', 'false');
setSetting.run('app_version', '3.1.0');
const defaults = { registration_mode: 'approval', site_name: 'Nova IPTV', max_streams_per_user: '3', announcement: '' };
for (const [k, v] of Object.entries(defaults)) if (!getSetting.get(k)) setSetting.run(k, v);

module.exports = { db, getSetting, setSetting };
