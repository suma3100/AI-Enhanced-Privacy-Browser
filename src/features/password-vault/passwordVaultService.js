const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { DatabaseSync } = require('node:sqlite');

function nowUtc() {
  return new Date().toISOString();
}

function originFromUrl(value) {
  try {
    const parsed = new URL(String(value || ''));
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return '';
    }
    return parsed.origin;
  } catch {
    return '';
  }
}

function createPasswordVaultService({ databasePath, safeStorage }) {
  fs.mkdirSync(path.dirname(databasePath), { recursive: true });

  const database = new DatabaseSync(databasePath);
  database.exec('PRAGMA journal_mode = WAL;');
  database.exec('PRAGMA synchronous = NORMAL;');
  database.exec('PRAGMA busy_timeout = 5000;');
  database.exec(`
    CREATE TABLE IF NOT EXISTS credentials (
      id TEXT PRIMARY KEY NOT NULL,
      origin TEXT NOT NULL,
      username TEXT NOT NULL,
      encrypted_password BLOB NOT NULL,
      created_at_utc TEXT NOT NULL,
      updated_at_utc TEXT NOT NULL
    ) STRICT;

    CREATE INDEX IF NOT EXISTS idx_credentials_origin
      ON credentials(origin);
  `);

  const insertStatement = database.prepare(`
    INSERT INTO credentials (
      id, origin, username, encrypted_password, created_at_utc, updated_at_utc
    ) VALUES (?, ?, ?, ?, ?, ?)
  `);
  const updateStatement = database.prepare(`
    UPDATE credentials
    SET origin = ?, username = ?, encrypted_password = ?, updated_at_utc = ?
    WHERE id = ?
  `);
  const deleteStatement = database.prepare('DELETE FROM credentials WHERE id = ?');
  const clearStatement = database.prepare('DELETE FROM credentials');
  const getStatement = database.prepare('SELECT * FROM credentials WHERE id = ?');
  const listStatement = database.prepare(`
    SELECT * FROM credentials
    WHERE (? = '' OR origin LIKE ? OR username LIKE ?)
    ORDER BY updated_at_utc DESC
    LIMIT ?
  `);
  const listByOriginStatement = database.prepare(`
    SELECT * FROM credentials
    WHERE origin = ?
    ORDER BY updated_at_utc DESC
  `);

  function ensureEncryptionAvailable() {
    if (!safeStorage?.isEncryptionAvailable?.()) {
      throw new Error('OS password encryption is unavailable on this device');
    }
  }

  function encryptPassword(password) {
    ensureEncryptionAvailable();
    return safeStorage.encryptString(String(password || ''));
  }

  function decryptPassword(buffer) {
    ensureEncryptionAvailable();
    return safeStorage.decryptString(Buffer.from(buffer));
  }

  function publicCredential(row) {
    return row && {
      id: row.id,
      origin: row.origin,
      username: row.username,
      createdAtUtc: row.created_at_utc,
      updatedAtUtc: row.updated_at_utc
    };
  }

  function saveCredential({ id, url, origin, username, password }) {
    const normalizedOrigin = originFromUrl(origin || url);
    if (!normalizedOrigin) {
      throw new Error('Credential origin must be a normal webpage origin');
    }
    if (!String(username || '').trim()) {
      throw new Error('Username is required');
    }
    if (!String(password || '')) {
      throw new Error('Password is required');
    }

    const encrypted = encryptPassword(password);
    const timestamp = nowUtc();

    if (id) {
      updateStatement.run(
        normalizedOrigin,
        String(username).slice(0, 512),
        encrypted,
        timestamp,
        id
      );
      return publicCredential(getStatement.get(id));
    }

    const newId = crypto.randomUUID();
    insertStatement.run(
      newId,
      normalizedOrigin,
      String(username).slice(0, 512),
      encrypted,
      timestamp,
      timestamp
    );
    return publicCredential(getStatement.get(newId));
  }

  function listCredentials({ query = '', limit = 100 } = {}) {
    const safeQuery = String(query || '').trim();
    const like = `%${safeQuery}%`;
    return listStatement
      .all(safeQuery, like, like, Math.min(Math.max(Number(limit) || 100, 1), 500))
      .map(publicCredential);
  }

  function listCredentialsForOrigin(origin) {
    const normalizedOrigin = originFromUrl(origin);
    if (!normalizedOrigin) {
      return [];
    }
    return listByOriginStatement.all(normalizedOrigin).map(publicCredential);
  }

  function getCredentialSecret({ id, targetUrl }) {
    const row = getStatement.get(id);
    const targetOrigin = originFromUrl(targetUrl);
    if (!row || !targetOrigin || row.origin !== targetOrigin) {
      throw new Error('Credential origin does not match the target page');
    }

    return {
      id: row.id,
      origin: row.origin,
      username: row.username,
      password: decryptPassword(row.encrypted_password)
    };
  }

  return {
    saveCredential,
    listCredentials,
    listCredentialsForOrigin,
    deleteCredential(id) {
      deleteStatement.run(id);
      return true;
    },
    clearCredentials() {
      clearStatement.run();
      return true;
    },
    getCredentialSecret,
    encryptionAvailable() {
      return Boolean(safeStorage?.isEncryptionAvailable?.());
    },
    close() {
      database.close();
    }
  };
}

module.exports = {
  createPasswordVaultService,
  originFromUrl
};
