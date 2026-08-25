const fs = require('fs');
const path = require('path');
const { DatabaseSync } = require('node:sqlite');

function parseEventRow(row) {
  if (!row) {
    return null;
  }

  return {
    eventId: row.event_id,
    eventType: row.event_type,
    eventTypeCode: row.event_type_code,
    occurredAtUtc: row.occurred_at_utc,
    sourceModule: row.source_module,
    severity: row.severity,
    schemaVersion: row.schema_version,
    details: JSON.parse(row.details_json),
    createdAtUtc: row.created_at_utc
  };
}

function parseAnchorRow(row) {
  if (!row) {
    return null;
  }

  return {
    eventId: row.event_id,
    eventKey: row.event_key,
    originalEventHash: row.original_event_hash,
    hashAlgorithm: row.hash_algorithm,
    anchorStatus: row.anchor_status,
    chainId: row.chain_id,
    contractAddress: row.contract_address,
    transactionHash: row.transaction_hash,
    blockNumber: row.block_number,
    anchoredAtUtc: row.anchored_at_utc,
    lastError: row.last_error
  };
}

function createAuditRepository({ databasePath }) {
  if (!databasePath || typeof databasePath !== 'string') {
    throw new Error('databasePath is required for the security audit repository');
  }

  fs.mkdirSync(path.dirname(databasePath), { recursive: true });

  const database = new DatabaseSync(databasePath);
  database.exec('PRAGMA foreign_keys = ON;');
  database.exec('PRAGMA journal_mode = WAL;');
  database.exec('PRAGMA synchronous = NORMAL;');
  database.exec('PRAGMA busy_timeout = 5000;');

  database.exec(`
    CREATE TABLE IF NOT EXISTS security_audit_events (
      event_id TEXT PRIMARY KEY NOT NULL,
      event_type TEXT NOT NULL,
      event_type_code INTEGER NOT NULL CHECK (event_type_code BETWEEN 1 AND 8),
      occurred_at_utc TEXT NOT NULL,
      source_module TEXT NOT NULL,
      severity TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'high', 'critical')),
      schema_version INTEGER NOT NULL CHECK (schema_version >= 1),
      details_json TEXT NOT NULL CHECK (json_valid(details_json)),
      created_at_utc TEXT NOT NULL
    ) STRICT;

    CREATE INDEX IF NOT EXISTS idx_security_audit_events_occurred
      ON security_audit_events(occurred_at_utc);

    CREATE INDEX IF NOT EXISTS idx_security_audit_events_type
      ON security_audit_events(event_type_code, occurred_at_utc);

    CREATE TABLE IF NOT EXISTS blockchain_anchors (
      event_id TEXT PRIMARY KEY NOT NULL,
      event_key TEXT NOT NULL UNIQUE,
      original_event_hash TEXT NOT NULL,
      hash_algorithm TEXT NOT NULL DEFAULT 'SHA-256' CHECK (hash_algorithm = 'SHA-256'),
      anchor_status TEXT NOT NULL CHECK (anchor_status IN ('pending', 'anchored', 'failed')),
      chain_id TEXT,
      contract_address TEXT,
      transaction_hash TEXT,
      block_number INTEGER,
      anchored_at_utc TEXT,
      last_error TEXT,
      FOREIGN KEY (event_id) REFERENCES security_audit_events(event_id) ON DELETE RESTRICT
    ) STRICT;

    CREATE INDEX IF NOT EXISTS idx_blockchain_anchors_status
      ON blockchain_anchors(anchor_status);
  `);

  const insertEventStatement = database.prepare(`
    INSERT INTO security_audit_events (
      event_id,
      event_type,
      event_type_code,
      occurred_at_utc,
      source_module,
      severity,
      schema_version,
      details_json,
      created_at_utc
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const getEventStatement = database.prepare(`
    SELECT *
    FROM security_audit_events
    WHERE event_id = ?
  `);

  const listEventsStatement = database.prepare(`
    SELECT *
    FROM security_audit_events
    ORDER BY occurred_at_utc DESC, created_at_utc DESC
    LIMIT ?
  `);

  const getAnchorStatement = database.prepare(`
    SELECT *
    FROM blockchain_anchors
    WHERE event_id = ?
  `);

  const getAnchorByEventKeyStatement = database.prepare(`
    SELECT *
    FROM blockchain_anchors
    WHERE event_key = ?
  `);

  const insertAnchorPendingStatement = database.prepare(`
    INSERT INTO blockchain_anchors (
      event_id,
      event_key,
      original_event_hash,
      hash_algorithm,
      anchor_status,
      last_error
    ) VALUES (?, ?, ?, 'SHA-256', 'pending', NULL)
  `);

  const markAnchorPendingStatement = database.prepare(`
    UPDATE blockchain_anchors
    SET
      anchor_status = 'pending',
      last_error = ?,
      transaction_hash = NULL,
      block_number = NULL,
      anchored_at_utc = NULL
    WHERE event_id = ?
  `);

  const markAnchorFailedStatement = database.prepare(`
    UPDATE blockchain_anchors
    SET
      anchor_status = 'failed',
      last_error = ?
    WHERE event_id = ?
  `);

  const markAnchorAnchoredStatement = database.prepare(`
    UPDATE blockchain_anchors
    SET
      anchor_status = 'anchored',
      chain_id = ?,
      contract_address = ?,
      transaction_hash = ?,
      block_number = ?,
      anchored_at_utc = ?,
      last_error = NULL
    WHERE event_id = ?
  `);

  const listRetryableAnchorsStatement = database.prepare(`
    SELECT *
    FROM blockchain_anchors
    WHERE anchor_status IN ('pending', 'failed')
    ORDER BY event_id ASC
    LIMIT ?
  `);

  const listRecentEventsWithAnchorsStatement = database.prepare(`
    SELECT
      events.event_id,
      events.event_type,
      events.event_type_code,
      events.occurred_at_utc,
      events.source_module,
      events.severity,
      events.schema_version,
      events.created_at_utc,
      anchors.event_key,
      anchors.anchor_status,
      anchors.chain_id,
      anchors.contract_address,
      anchors.transaction_hash,
      anchors.block_number,
      anchors.anchored_at_utc,
      anchors.last_error
    FROM security_audit_events events
    LEFT JOIN blockchain_anchors anchors
      ON anchors.event_id = events.event_id
    ORDER BY events.occurred_at_utc DESC, events.created_at_utc DESC
    LIMIT ?
  `);

  return {
    get databasePath() {
      return databasePath;
    },

    insertEvent(event) {
      insertEventStatement.run(
        event.eventId,
        event.eventType,
        event.eventTypeCode,
        event.occurredAtUtc,
        event.sourceModule,
        event.severity,
        event.schemaVersion,
        JSON.stringify(event.details),
        event.createdAtUtc
      );
      return this.getEventById(event.eventId);
    },

    getEventById(eventId) {
      return parseEventRow(getEventStatement.get(eventId));
    },

    listEvents(limit = 100) {
      const safeLimit = Number.isInteger(limit)
        ? Math.min(Math.max(limit, 1), 1000)
        : 100;
      return listEventsStatement.all(safeLimit).map(parseEventRow);
    },

    getAnchorByEventId(eventId) {
      return parseAnchorRow(getAnchorStatement.get(eventId));
    },

    getAnchorByEventKey(eventKey) {
      return parseAnchorRow(getAnchorByEventKeyStatement.get(eventKey));
    },

    createPendingAnchor({ eventId, eventKey, originalEventHash }) {
      insertAnchorPendingStatement.run(eventId, eventKey, originalEventHash);
      return this.getAnchorByEventId(eventId);
    },

    markAnchorPending(eventId, lastError) {
      markAnchorPendingStatement.run(lastError || null, eventId);
      return this.getAnchorByEventId(eventId);
    },

    markAnchorFailed(eventId, lastError) {
      markAnchorFailedStatement.run(lastError || null, eventId);
      return this.getAnchorByEventId(eventId);
    },

    markAnchorAnchored(eventId, {
      chainId,
      contractAddress,
      transactionHash,
      blockNumber,
      anchoredAtUtc
    }) {
      markAnchorAnchoredStatement.run(
        chainId ? String(chainId) : null,
        contractAddress || null,
        transactionHash || null,
        Number.isInteger(blockNumber) ? blockNumber : null,
        anchoredAtUtc || new Date().toISOString(),
        eventId
      );
      return this.getAnchorByEventId(eventId);
    },

    listRetryableAnchors(limit = 25) {
      const safeLimit = Number.isInteger(limit)
        ? Math.min(Math.max(limit, 1), 100)
        : 25;
      return listRetryableAnchorsStatement.all(safeLimit).map(parseAnchorRow);
    },

    listRecentEventsWithAnchors(limit = 20) {
      const safeLimit = Number.isInteger(limit)
        ? Math.min(Math.max(limit, 1), 100)
        : 20;

      return listRecentEventsWithAnchorsStatement.all(safeLimit).map((row) => ({
        eventId: row.event_id,
        eventType: row.event_type,
        eventTypeCode: row.event_type_code,
        occurredAtUtc: row.occurred_at_utc,
        sourceModule: row.source_module,
        severity: row.severity,
        schemaVersion: row.schema_version,
        createdAtUtc: row.created_at_utc,
        anchor: row.event_key
          ? {
              eventKey: row.event_key,
              anchorStatus: row.anchor_status,
              chainId: row.chain_id,
              contractAddress: row.contract_address,
              transactionHash: row.transaction_hash,
              blockNumber: row.block_number,
              anchoredAtUtc: row.anchored_at_utc,
              lastError: row.last_error
            }
          : null
      }));
    },

    countEvents() {
      return Number(database.prepare('SELECT COUNT(*) AS count FROM security_audit_events').get().count);
    },

    countAnchors() {
      return Number(database.prepare('SELECT COUNT(*) AS count FROM blockchain_anchors').get().count);
    },

    close() {
      database.close();
    }
  };
}

module.exports = {
  createAuditRepository
};
