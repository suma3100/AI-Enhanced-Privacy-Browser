const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { DatabaseSync } = require('node:sqlite');

function nowUtc() {
  return new Date().toISOString();
}

function isNormalWebUrl(value) {
  try {
    const parsed = new URL(String(value || ''));
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

function parseJson(value, fallback) {
  try {
    return JSON.parse(value);
  } catch {
    return fallback;
  }
}

function createBrowserDataService({ databasePath }) {
  fs.mkdirSync(path.dirname(databasePath), { recursive: true });

  const database = new DatabaseSync(databasePath);
  database.exec('PRAGMA journal_mode = WAL;');
  database.exec('PRAGMA synchronous = NORMAL;');
  database.exec('PRAGMA busy_timeout = 5000;');
  database.exec(`
    CREATE TABLE IF NOT EXISTS history_entries (
      id TEXT PRIMARY KEY NOT NULL,
      url TEXT NOT NULL,
      title TEXT NOT NULL,
      visited_at_utc TEXT NOT NULL
    ) STRICT;

    CREATE INDEX IF NOT EXISTS idx_history_visited
      ON history_entries(visited_at_utc);

    CREATE TABLE IF NOT EXISTS downloads (
      id TEXT PRIMARY KEY NOT NULL,
      filename TEXT NOT NULL,
      source_url TEXT NOT NULL,
      download_path TEXT NOT NULL,
      state TEXT NOT NULL,
      received_bytes INTEGER NOT NULL DEFAULT 0,
      total_bytes INTEGER NOT NULL DEFAULT 0,
      started_at_utc TEXT NOT NULL,
      completed_at_utc TEXT,
      error TEXT
    ) STRICT;

    CREATE INDEX IF NOT EXISTS idx_downloads_started
      ON downloads(started_at_utc);

    CREATE TABLE IF NOT EXISTS bookmarks (
      id TEXT PRIMARY KEY NOT NULL,
      title TEXT NOT NULL,
      url TEXT NOT NULL UNIQUE,
      folder TEXT NOT NULL DEFAULT '',
      created_at_utc TEXT NOT NULL,
      updated_at_utc TEXT NOT NULL
    ) STRICT;

    CREATE TABLE IF NOT EXISTS search_queries (
      id TEXT PRIMARY KEY NOT NULL,
      query TEXT NOT NULL UNIQUE,
      search_engine TEXT NOT NULL,
      use_count INTEGER NOT NULL DEFAULT 1,
      first_searched_at_utc TEXT NOT NULL,
      last_searched_at_utc TEXT NOT NULL
    ) STRICT;

    CREATE INDEX IF NOT EXISTS idx_search_queries_last
      ON search_queries(last_searched_at_utc);

    CREATE TABLE IF NOT EXISTS browser_preferences (
      key TEXT PRIMARY KEY NOT NULL,
      value_json TEXT NOT NULL CHECK (json_valid(value_json)),
      updated_at_utc TEXT NOT NULL
    ) STRICT;
  `);

  const addHistoryStatement = database.prepare(`
    INSERT INTO history_entries (id, url, title, visited_at_utc)
    VALUES (?, ?, ?, ?)
  `);
  const listHistoryStatement = database.prepare(`
    SELECT * FROM history_entries
    WHERE (? = '' OR title LIKE ? OR url LIKE ?)
    ORDER BY visited_at_utc DESC
    LIMIT ?
  `);
  const deleteHistoryStatement = database.prepare('DELETE FROM history_entries WHERE id = ?');
  const clearHistoryStatement = database.prepare('DELETE FROM history_entries');
  const upsertSearchQueryStatement = database.prepare(`
    INSERT INTO search_queries (
      id, query, search_engine, use_count, first_searched_at_utc, last_searched_at_utc
    ) VALUES (?, ?, ?, 1, ?, ?)
    ON CONFLICT(query) DO UPDATE SET
      use_count = use_count + 1,
      last_searched_at_utc = excluded.last_searched_at_utc
  `);
  const listSearchQueryStatement = database.prepare(`
    SELECT *
    FROM search_queries
    WHERE (? = '' OR query LIKE ?)
    ORDER BY last_searched_at_utc DESC
    LIMIT ?
  `);
  const clearSearchQueriesStatement = database.prepare('DELETE FROM search_queries');

  const insertDownloadStatement = database.prepare(`
    INSERT INTO downloads (
      id, filename, source_url, download_path, state, received_bytes,
      total_bytes, started_at_utc, completed_at_utc, error
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const updateDownloadStatement = database.prepare(`
    UPDATE downloads
    SET state = ?, received_bytes = ?, total_bytes = ?, completed_at_utc = ?, error = ?
    WHERE id = ?
  `);
  const listDownloadsStatement = database.prepare(`
    SELECT * FROM downloads
    ORDER BY started_at_utc DESC
    LIMIT ?
  `);
  const getDownloadStatement = database.prepare('SELECT * FROM downloads WHERE id = ?');
  const clearDownloadsStatement = database.prepare('DELETE FROM downloads');

  const insertBookmarkStatement = database.prepare(`
    INSERT INTO bookmarks (id, title, url, folder, created_at_utc, updated_at_utc)
    VALUES (?, ?, ?, ?, ?, ?)
  `);
  const updateBookmarkStatement = database.prepare(`
    UPDATE bookmarks
    SET title = ?, folder = ?, updated_at_utc = ?
    WHERE id = ?
  `);
  const deleteBookmarkStatement = database.prepare('DELETE FROM bookmarks WHERE id = ?');
  const clearBookmarksStatement = database.prepare('DELETE FROM bookmarks');
  const getBookmarkByUrlStatement = database.prepare('SELECT * FROM bookmarks WHERE url = ?');
  const getBookmarkStatement = database.prepare('SELECT * FROM bookmarks WHERE id = ?');
  const listBookmarksStatement = database.prepare(`
    SELECT * FROM bookmarks
    WHERE (? = '' OR title LIKE ? OR url LIKE ? OR folder LIKE ?)
    ORDER BY created_at_utc DESC
    LIMIT ?
  `);

  const getPreferenceStatement = database.prepare('SELECT value_json FROM browser_preferences WHERE key = ?');
  const setPreferenceStatement = database.prepare(`
    INSERT INTO browser_preferences (key, value_json, updated_at_utc)
    VALUES (?, ?, ?)
    ON CONFLICT(key) DO UPDATE SET
      value_json = excluded.value_json,
      updated_at_utc = excluded.updated_at_utc
  `);

  function historyRow(row) {
    return row && {
      id: row.id,
      url: row.url,
      title: row.title,
      visitedAtUtc: row.visited_at_utc
    };
  }

  function downloadRow(row) {
    return row && {
      id: row.id,
      filename: row.filename,
      sourceUrl: row.source_url,
      downloadPath: row.download_path,
      state: row.state,
      receivedBytes: row.received_bytes,
      totalBytes: row.total_bytes,
      startedAtUtc: row.started_at_utc,
      completedAtUtc: row.completed_at_utc,
      error: row.error
    };
  }

  function bookmarkRow(row) {
    return row && {
      id: row.id,
      title: row.title,
      url: row.url,
      folder: row.folder,
      createdAtUtc: row.created_at_utc,
      updatedAtUtc: row.updated_at_utc
    };
  }

  function normalizeSearchQuery(query) {
    return String(query || '').trim().replace(/\s+/g, ' ');
  }

  function scoreSuggestion(text, detail, type, query, recencyIndex = 0, count = 1) {
    const needle = String(query || '').trim().toLowerCase();
    const hay = String(text || '').toLowerCase();
    const secondary = String(detail || '').toLowerCase();
    let score = 0;

    if (!needle) {
      score += 20;
    } else if (hay === needle) {
      score += 120;
    } else if (hay.startsWith(needle)) {
      score += 100;
    } else if (secondary.startsWith(needle)) {
      score += 80;
    } else if (hay.includes(needle)) {
      score += 60;
    } else if (secondary.includes(needle)) {
      score += 45;
    }

    if (type === 'bookmark') {
      score += 18;
    }
    if (type === 'search') {
      score += Math.min(Number(count) || 1, 10);
    }

    return score - recencyIndex;
  }

  function addHistory({ url, title, anonymous }) {
    if (anonymous || !isNormalWebUrl(url)) {
      return null;
    }

    addHistoryStatement.run(
      crypto.randomUUID(),
      String(url).slice(0, 4096),
      String(title || url).slice(0, 512),
      nowUtc()
    );
    return true;
  }

  function listHistory({ query = '', limit = 100 } = {}) {
    const safeQuery = String(query || '').trim();
    const like = `%${safeQuery}%`;
    return listHistoryStatement
      .all(safeQuery, like, like, Math.min(Math.max(Number(limit) || 100, 1), 500))
      .map(historyRow);
  }

  function recordSearchQuery({ query, searchEngine = 'duckduckgo', anonymous }) {
    const normalized = normalizeSearchQuery(query);
    if (anonymous || !normalized) {
      return null;
    }

    const timestamp = nowUtc();
    upsertSearchQueryStatement.run(
      crypto.randomUUID(),
      normalized,
      String(searchEngine || 'duckduckgo').slice(0, 80),
      timestamp,
      timestamp
    );
    return true;
  }

  function getOmniboxSuggestions({ query = '', limit = 8 } = {}) {
    const safeQuery = normalizeSearchQuery(query);
    const like = `%${safeQuery}%`;
    const safeLimit = Math.min(Math.max(Number(limit) || 8, 1), 12);
    const seen = new Set();
    const suggestions = [];

    listSearchQueryStatement
      .all(safeQuery, like, 30)
      .forEach((row, index) => {
        const key = `search:${row.query.toLowerCase()}`;
        if (seen.has(key)) return;
        seen.add(key);
        suggestions.push({
          type: 'search',
          title: row.query,
          detail: row.search_engine,
          value: row.query,
          useCount: row.use_count,
          score: scoreSuggestion(row.query, row.search_engine, 'search', safeQuery, index, row.use_count)
        });
      });

    listBookmarks({ query: safeQuery, limit: 30 })
      .forEach((row, index) => {
        const key = `url:${row.url.toLowerCase()}`;
        if (seen.has(key)) return;
        seen.add(key);
        suggestions.push({
          type: 'bookmark',
          title: row.title,
          detail: row.url,
          value: row.url,
          score: scoreSuggestion(row.title, row.url, 'bookmark', safeQuery, index)
        });
      });

    listHistory({ query: safeQuery, limit: 60 })
      .forEach((row, index) => {
        const key = `url:${row.url.toLowerCase()}`;
        if (seen.has(key)) return;
        seen.add(key);
        suggestions.push({
          type: 'history',
          title: row.title,
          detail: row.url,
          value: row.url,
          score: scoreSuggestion(row.title, row.url, 'history', safeQuery, index)
        });
      });

    return suggestions
      .filter((item) => !safeQuery || item.score > 0)
      .sort((left, right) => right.score - left.score)
      .slice(0, safeLimit)
      .map(({ score, ...item }) => item);
  }

  function createDownload(record) {
    const id = crypto.randomUUID();
    insertDownloadStatement.run(
      id,
      String(record.filename || 'download').slice(0, 512),
      String(record.sourceUrl || '').slice(0, 4096),
      String(record.downloadPath || '').slice(0, 4096),
      record.state || 'progressing',
      Number(record.receivedBytes) || 0,
      Number(record.totalBytes) || 0,
      nowUtc(),
      null,
      null
    );
    return id;
  }

  function updateDownload(id, patch) {
    updateDownloadStatement.run(
      patch.state || 'progressing',
      Number(patch.receivedBytes) || 0,
      Number(patch.totalBytes) || 0,
      patch.completedAtUtc || null,
      patch.error || null,
      id
    );
    return downloadRow(getDownloadStatement.get(id));
  }

  function listDownloads({ limit = 100 } = {}) {
    return listDownloadsStatement
      .all(Math.min(Math.max(Number(limit) || 100, 1), 500))
      .map(downloadRow);
  }

  function addBookmark({ url, title, folder = '' }) {
    if (!isNormalWebUrl(url)) {
      throw new Error('Only normal webpages can be bookmarked');
    }

    const existing = getBookmarkByUrlStatement.get(url);
    if (existing) {
      return bookmarkRow(existing);
    }

    const id = crypto.randomUUID();
    const timestamp = nowUtc();
    insertBookmarkStatement.run(
      id,
      String(title || url).slice(0, 512),
      String(url).slice(0, 4096),
      String(folder || '').slice(0, 128),
      timestamp,
      timestamp
    );
    return bookmarkRow(getBookmarkStatement.get(id));
  }

  function updateBookmark({ id, title, folder = '' }) {
    updateBookmarkStatement.run(
      String(title || '').slice(0, 512),
      String(folder || '').slice(0, 128),
      nowUtc(),
      id
    );
    return bookmarkRow(getBookmarkStatement.get(id));
  }

  function listBookmarks({ query = '', limit = 200 } = {}) {
    const safeQuery = String(query || '').trim();
    const like = `%${safeQuery}%`;
    return listBookmarksStatement
      .all(safeQuery, like, like, like, Math.min(Math.max(Number(limit) || 200, 1), 500))
      .map(bookmarkRow);
  }

  function getPreference(key, fallback = null) {
    const row = getPreferenceStatement.get(key);
    return row ? parseJson(row.value_json, fallback) : fallback;
  }

  function setPreference(key, value) {
    setPreferenceStatement.run(String(key), JSON.stringify(value), nowUtc());
    return getPreference(key);
  }

  return {
    addHistory,
    listHistory,
    deleteHistory(id) {
      deleteHistoryStatement.run(id);
      return true;
    },
    clearHistory() {
      clearHistoryStatement.run();
      clearSearchQueriesStatement.run();
      return true;
    },
    recordSearchQuery,
    getOmniboxSuggestions,
    createDownload,
    updateDownload,
    listDownloads,
    getDownload(id) {
      return downloadRow(getDownloadStatement.get(id));
    },
    clearDownloads() {
      clearDownloadsStatement.run();
      return true;
    },
    addBookmark,
    updateBookmark,
    deleteBookmark(id) {
      deleteBookmarkStatement.run(id);
      return true;
    },
    clearBookmarks() {
      clearBookmarksStatement.run();
      return true;
    },
    listBookmarks,
    getBookmarkByUrl(url) {
      return bookmarkRow(getBookmarkByUrlStatement.get(url));
    },
    getPreference,
    setPreference,
    close() {
      database.close();
    }
  };
}

module.exports = {
  createBrowserDataService
};
