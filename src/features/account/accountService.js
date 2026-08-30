const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { DatabaseSync } = require('node:sqlite');

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const SCRYPT_KEY_LENGTH = 64;

function nowUtc() {
  return new Date().toISOString();
}

function normalizeEmail(email) {
  return String(email || '').trim().toLowerCase();
}

function hashPassword(password, salt) {
  return new Promise((resolve, reject) => {
    crypto.scrypt(String(password), salt, SCRYPT_KEY_LENGTH, (error, derivedKey) => {
      if (error) {
        reject(error);
        return;
      }
      resolve(derivedKey.toString('hex'));
    });
  });
}

function publicUser(row) {
  if (!row) {
    return null;
  }

  return {
    id: row.id,
    name: row.name,
    email: row.email,
    createdAtUtc: row.created_at_utc,
    updatedAtUtc: row.updated_at_utc
  };
}

function createAccountService({ databasePath, safeStorage }) {
  fs.mkdirSync(path.dirname(databasePath), { recursive: true });

  const database = new DatabaseSync(databasePath);
  database.exec('PRAGMA journal_mode = WAL;');
  database.exec('PRAGMA synchronous = NORMAL;');
  database.exec('PRAGMA busy_timeout = 5000;');
  database.exec(`
    CREATE TABLE IF NOT EXISTS accounts (
      id TEXT PRIMARY KEY NOT NULL,
      name TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      password_salt TEXT NOT NULL,
      created_at_utc TEXT NOT NULL,
      updated_at_utc TEXT NOT NULL
    ) STRICT;

    CREATE TABLE IF NOT EXISTS account_session (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      encrypted_user_id BLOB,
      updated_at_utc TEXT
    ) STRICT;
  `);

  const getByEmail = database.prepare('SELECT * FROM accounts WHERE email = ?');
  const getById = database.prepare('SELECT * FROM accounts WHERE id = ?');
  const insertAccount = database.prepare(`
    INSERT INTO accounts (
      id, name, email, password_hash, password_salt, created_at_utc, updated_at_utc
    ) VALUES (?, ?, ?, ?, ?, ?, ?)
  `);
  const updateProfileStatement = database.prepare(`
    UPDATE accounts
    SET name = ?, updated_at_utc = ?
    WHERE id = ?
  `);
  const upsertSession = database.prepare(`
    INSERT INTO account_session (id, encrypted_user_id, updated_at_utc)
    VALUES (1, ?, ?)
    ON CONFLICT(id) DO UPDATE SET
      encrypted_user_id = excluded.encrypted_user_id,
      updated_at_utc = excluded.updated_at_utc
  `);
  const clearSessionStatement = database.prepare(`
    INSERT INTO account_session (id, encrypted_user_id, updated_at_utc)
    VALUES (1, NULL, ?)
    ON CONFLICT(id) DO UPDATE SET
      encrypted_user_id = NULL,
      updated_at_utc = excluded.updated_at_utc
  `);
  const getSession = database.prepare('SELECT encrypted_user_id FROM account_session WHERE id = 1');

  function encryptSessionUserId(userId) {
    const text = String(userId || '');
    if (!text) {
      return null;
    }

    if (safeStorage?.isEncryptionAvailable?.()) {
      return safeStorage.encryptString(text);
    }

    return Buffer.from(text, 'utf8');
  }

  function decryptSessionUserId(buffer) {
    if (!buffer) {
      return '';
    }

    try {
      if (safeStorage?.isEncryptionAvailable?.()) {
        return safeStorage.decryptString(Buffer.from(buffer));
      }
      return Buffer.from(buffer).toString('utf8');
    } catch {
      return '';
    }
  }

  async function verifyPassword(row, password) {
    if (!row) {
      return false;
    }

    const candidate = await hashPassword(password, row.password_salt);
    const left = Buffer.from(candidate, 'hex');
    const right = Buffer.from(row.password_hash, 'hex');
    return left.length === right.length && crypto.timingSafeEqual(left, right);
  }

  async function createAccount({ name, email, password, confirmPassword }) {
    const cleanName = String(name || '').trim();
    const cleanEmail = normalizeEmail(email);

    if (!cleanName) {
      throw new Error('Name is required');
    }
    if (!EMAIL_PATTERN.test(cleanEmail)) {
      throw new Error('Enter a valid email address');
    }
    if (String(password || '').length < 10) {
      throw new Error('Password must be at least 10 characters');
    }
    if (password !== confirmPassword) {
      throw new Error('Passwords do not match');
    }
    if (getByEmail.get(cleanEmail)) {
      throw new Error('An account with that email already exists');
    }

    const id = crypto.randomUUID();
    const salt = crypto.randomBytes(32).toString('hex');
    const passwordHash = await hashPassword(password, salt);
    const timestamp = nowUtc();
    insertAccount.run(id, cleanName, cleanEmail, passwordHash, salt, timestamp, timestamp);
    upsertSession.run(encryptSessionUserId(id), timestamp);

    return publicUser(getById.get(id));
  }

  async function signIn({ email, password }) {
    const row = getByEmail.get(normalizeEmail(email));
    if (!await verifyPassword(row, password)) {
      throw new Error('Invalid email or password');
    }

    upsertSession.run(encryptSessionUserId(row.id), nowUtc());
    return publicUser(row);
  }

  function signOut() {
    clearSessionStatement.run(nowUtc());
    return true;
  }

  function getCurrentUser() {
    const userId = decryptSessionUserId(getSession.get()?.encrypted_user_id);
    return publicUser(getById.get(userId));
  }

  function updateProfile({ name }) {
    const current = getCurrentUser();
    if (!current) {
      throw new Error('Sign in first');
    }

    const cleanName = String(name || '').trim();
    if (!cleanName) {
      throw new Error('Name is required');
    }

    updateProfileStatement.run(cleanName, nowUtc(), current.id);
    return publicUser(getById.get(current.id));
  }

  return {
    createAccount,
    signIn,
    signOut,
    getCurrentUser,
    updateProfile,
    close() {
      database.close();
    }
  };
}

module.exports = {
  createAccountService
};
