-- 使用者資料表（密碼以加鹽雜湊儲存，資料庫裡看不到明碼）
CREATE TABLE IF NOT EXISTS users (
  username   TEXT PRIMARY KEY COLLATE NOCASE,
  salt       TEXT NOT NULL,
  hash       TEXT NOT NULL,
  active     INTEGER NOT NULL DEFAULT 1,
  note       TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  last_login TEXT
);

-- 登入失敗紀錄（用來擋暴力猜密碼）
CREATE TABLE IF NOT EXISTS login_attempts (
  id       INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL,
  ts       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_attempts ON login_attempts (username, ts);
