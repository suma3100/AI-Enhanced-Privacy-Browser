const crypto = require('crypto');
const {
  AUDIT_SCHEMA_VERSION,
  SEVERITIES,
  getEventDefinition
} = require('./auditEventTypes');
const {
  sanitizeSecurityEventDetails
} = require('./auditSanitizer');
const { ADAPTER_ERROR_CODES } = require('./blockchainAdapter');
const { deriveAuditEventKey, hashAuditEvent } = require('./hashService');

function normalizeUtcTimestamp(value, fieldName) {
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) {
    throw new Error(`${fieldName} must be a valid date/time`);
  }
  return date.toISOString();
}

function createAuditService({ repository, now = () => new Date() }) {
  if (!repository || typeof repository.insertEvent !== 'function') {
    throw new Error('A security audit repository is required');
  }

  function recordSecurityEvent({
      eventId = crypto.randomUUID(),
      eventType,
      occurredAt = now(),
      severity,
      details
    }) {
    const definition = getEventDefinition(eventType);
    const normalizedSeverity = severity || definition.defaultSeverity;

    if (!SEVERITIES.includes(normalizedSeverity)) {
      throw new Error(`Unsupported audit severity: ${String(normalizedSeverity || '')}`);
    }

    const event = {
      eventId: String(eventId).toLowerCase(),
      eventType,
      eventTypeCode: definition.code,
      occurredAtUtc: normalizeUtcTimestamp(occurredAt, 'occurredAt'),
      sourceModule: definition.sourceModule,
      severity: normalizedSeverity,
      schemaVersion: AUDIT_SCHEMA_VERSION,
      details: sanitizeSecurityEventDetails(eventType, details),
      createdAtUtc: normalizeUtcTimestamp(now(), 'createdAt')
    };

    return repository.insertEvent(event);
  }

  function buildProof(event) {
    return {
      eventKey: deriveAuditEventKey(event.eventId),
      eventHash: hashAuditEvent(event)
    };
  }

  async function attemptAnchor({ event, anchor, blockchainAdapter }) {
    if (!blockchainAdapter || typeof blockchainAdapter.anchorProof !== 'function') {
      repository.markAnchorPending(event.eventId, 'BLOCKCHAIN_ADAPTER_NOT_CONFIGURED');
      return {
        blockchainAnchored: false,
        anchorStatus: 'pending',
        blockchainErrorCode: 'BLOCKCHAIN_ADAPTER_NOT_CONFIGURED'
      };
    }

    const existingProof = await blockchainAdapter.getAnchor(anchor.eventKey);
    if (existingProof.ok) {
      if (existingProof.proof.eventHash === anchor.originalEventHash) {
        const updated = repository.markAnchorAnchored(event.eventId, {
          chainId: existingProof.chainId,
          contractAddress: existingProof.contractAddress,
          anchoredAtUtc: normalizeUtcTimestamp(now(), 'anchoredAt')
        });
        return {
          blockchainAnchored: true,
          anchorStatus: updated.anchorStatus,
          chainId: updated.chainId,
          contractAddress: updated.contractAddress,
          transactionHash: updated.transactionHash,
          blockNumber: updated.blockNumber,
          reconciledExistingProof: true
        };
      }

      repository.markAnchorFailed(event.eventId, 'BLOCKCHAIN_HASH_MISMATCH');
      return {
        blockchainAnchored: false,
        anchorStatus: 'failed',
        blockchainErrorCode: 'BLOCKCHAIN_HASH_MISMATCH'
      };
    }

    if (existingProof.code && existingProof.code !== ADAPTER_ERROR_CODES.ANCHOR_NOT_FOUND) {
      const retryable = existingProof.code === ADAPTER_ERROR_CODES.CHAIN_UNAVAILABLE ||
        existingProof.code === ADAPTER_ERROR_CODES.CONTRACT_UNAVAILABLE ||
        existingProof.code === ADAPTER_ERROR_CODES.CONTRACT_NOT_DEPLOYED ||
        existingProof.code === ADAPTER_ERROR_CODES.READ_FAILED;
      const updated = retryable
        ? repository.markAnchorPending(event.eventId, existingProof.code)
        : repository.markAnchorFailed(event.eventId, existingProof.code);
      return {
        blockchainAnchored: false,
        anchorStatus: updated.anchorStatus,
        blockchainErrorCode: existingProof.code
      };
    }

    const submitted = await blockchainAdapter.anchorProof({
      eventKey: anchor.eventKey,
      eventHash: anchor.originalEventHash,
      eventTypeCode: event.eventTypeCode,
      schemaVersion: event.schemaVersion,
      occurredAt: event.occurredAtUtc
    });

    if (submitted.ok) {
      const updated = repository.markAnchorAnchored(event.eventId, {
        chainId: submitted.chainId,
        contractAddress: submitted.contractAddress,
        transactionHash: submitted.transactionHash,
        blockNumber: submitted.blockNumber,
        anchoredAtUtc: normalizeUtcTimestamp(now(), 'anchoredAt')
      });
      return {
        blockchainAnchored: true,
        anchorStatus: updated.anchorStatus,
        chainId: updated.chainId,
        contractAddress: updated.contractAddress,
        transactionHash: updated.transactionHash,
        blockNumber: updated.blockNumber
      };
    }

    const retryable = submitted.code === ADAPTER_ERROR_CODES.CHAIN_UNAVAILABLE ||
      submitted.code === ADAPTER_ERROR_CODES.CONTRACT_UNAVAILABLE ||
      submitted.code === ADAPTER_ERROR_CODES.CONTRACT_NOT_DEPLOYED ||
      submitted.code === ADAPTER_ERROR_CODES.TRANSACTION_FAILED;
    const updated = retryable
      ? repository.markAnchorPending(event.eventId, submitted.code)
      : repository.markAnchorFailed(event.eventId, submitted.code);
    return {
      blockchainAnchored: false,
      anchorStatus: updated.anchorStatus,
      blockchainErrorCode: submitted.code
    };
  }

  async function recordSecurityEventWithAnchor({ blockchainAdapter, ...eventInput }) {
    let event;
    try {
      event = recordSecurityEvent(eventInput);
    } catch (error) {
      return {
        eventRecorded: false,
        databaseError: true,
        errorCode: 'DATABASE_RECORD_FAILED',
        message: error.message
      };
    }

    const proof = buildProof(event);
    let anchor;
    try {
      anchor = repository.createPendingAnchor({
        eventId: event.eventId,
        eventKey: proof.eventKey,
        originalEventHash: proof.eventHash
      });
    } catch (error) {
      return {
        eventRecorded: true,
        eventId: event.eventId,
        eventHash: proof.eventHash,
        eventKey: proof.eventKey,
        anchorStatus: null,
        blockchainAnchored: false,
        anchorMetadataCreated: false,
        blockchainErrorCode: 'ANCHOR_METADATA_FAILED',
        message: error.message
      };
    }

    const anchorResult = await attemptAnchor({ event, anchor, blockchainAdapter });
    return {
      eventRecorded: true,
      eventId: event.eventId,
      eventHash: proof.eventHash,
      eventKey: proof.eventKey,
      anchorMetadataCreated: true,
      ...anchorResult
    };
  }

  async function retryPendingAnchors({ blockchainAdapter, limit = 25 } = {}) {
    const anchors = repository.listRetryableAnchors(limit);
    const results = [];

    for (const anchor of anchors) {
      const event = repository.getEventById(anchor.eventId);
      if (!event) {
        repository.markAnchorFailed(anchor.eventId, 'DATABASE_RECORD_NOT_FOUND');
        results.push({
          eventId: anchor.eventId,
          eventKey: anchor.eventKey,
          anchorStatus: 'failed',
          blockchainAnchored: false,
          blockchainErrorCode: 'DATABASE_RECORD_NOT_FOUND'
        });
        continue;
      }

      const currentHash = hashAuditEvent(event);
      if (currentHash !== anchor.originalEventHash) {
        repository.markAnchorFailed(anchor.eventId, 'LOCAL_RECORD_CHANGED_BEFORE_ANCHOR');
        results.push({
          eventId: anchor.eventId,
          eventKey: anchor.eventKey,
          currentEventHash: currentHash,
          originalEventHash: anchor.originalEventHash,
          anchorStatus: 'failed',
          blockchainAnchored: false,
          blockchainErrorCode: 'LOCAL_RECORD_CHANGED_BEFORE_ANCHOR'
        });
        continue;
      }

      const anchorResult = await attemptAnchor({ event, anchor, blockchainAdapter });
      results.push({
        eventId: event.eventId,
        eventKey: anchor.eventKey,
        eventHash: anchor.originalEventHash,
        ...anchorResult
      });
    }

    return {
      attempted: results.length,
      results
    };
  }

  return {
    recordSecurityEvent,
    recordSecurityEventWithAnchor,
    retryPendingAnchors,

    getEvent(eventId) {
      return repository.getEventById(eventId);
    },

    listEvents(limit) {
      return repository.listEvents(limit);
    }
  };
}

module.exports = {
  createAuditService
};
