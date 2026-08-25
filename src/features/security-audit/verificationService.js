const { AUDIT_SCHEMA_VERSION } = require('./auditEventTypes');
const { ADAPTER_ERROR_CODES } = require('./blockchainAdapter');
const { deriveAuditEventKey, hashAuditEvent } = require('./hashService');

const VERIFICATION_STATUSES = Object.freeze({
  VERIFIED: 'VERIFIED',
  TAMPERED: 'TAMPERED',
  NOT_ANCHORED: 'NOT_ANCHORED',
  ANCHOR_NOT_FOUND: 'ANCHOR_NOT_FOUND',
  CHAIN_UNAVAILABLE: 'CHAIN_UNAVAILABLE',
  DATABASE_RECORD_NOT_FOUND: 'DATABASE_RECORD_NOT_FOUND',
  UNSUPPORTED_SCHEMA: 'UNSUPPORTED_SCHEMA',
  VERIFICATION_ERROR: 'VERIFICATION_ERROR'
});

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function verificationResult(status, values = {}) {
  return {
    ok: status === VERIFICATION_STATUSES.VERIFIED,
    status,
    ...values
  };
}

function mapAdapterStatus(adapterResult) {
  switch (adapterResult && adapterResult.code) {
    case ADAPTER_ERROR_CODES.ANCHOR_NOT_FOUND:
      return VERIFICATION_STATUSES.ANCHOR_NOT_FOUND;
    case ADAPTER_ERROR_CODES.CHAIN_UNAVAILABLE:
      return VERIFICATION_STATUSES.CHAIN_UNAVAILABLE;
    default:
      return VERIFICATION_STATUSES.VERIFICATION_ERROR;
  }
}

function createVerificationService({ repository, blockchainAdapter }) {
  if (!repository || typeof repository.getEventById !== 'function') {
    throw new Error('A security audit repository is required for verification');
  }
  if (!blockchainAdapter || typeof blockchainAdapter.getAnchor !== 'function') {
    throw new Error('A blockchain audit adapter is required for verification');
  }

  return {
    async verifyEvent(eventId) {
      const normalizedEventId = String(eventId || '').toLowerCase();
      if (!UUID_PATTERN.test(normalizedEventId)) {
        return verificationResult(VERIFICATION_STATUSES.VERIFICATION_ERROR, {
          eventId: normalizedEventId || null,
          message: 'Invalid security audit event ID'
        });
      }

      let event;
      try {
        event = repository.getEventById(normalizedEventId);
      } catch {
        return verificationResult(VERIFICATION_STATUSES.VERIFICATION_ERROR, {
          eventId: normalizedEventId,
          message: 'Failed to load or parse current SQLite audit evidence'
        });
      }

      if (!event) {
        return verificationResult(VERIFICATION_STATUSES.DATABASE_RECORD_NOT_FOUND, {
          eventId: normalizedEventId
        });
      }

      if (Number(event.schemaVersion) !== AUDIT_SCHEMA_VERSION) {
        return verificationResult(VERIFICATION_STATUSES.UNSUPPORTED_SCHEMA, {
          eventId: event.eventId,
          eventType: event.eventType,
          schemaVersion: event.schemaVersion,
          supportedSchemaVersion: AUDIT_SCHEMA_VERSION
        });
      }

      let eventKey;
      let currentDatabaseHash;
      try {
        eventKey = deriveAuditEventKey(event.eventId);
        currentDatabaseHash = hashAuditEvent(event);
      } catch {
        return verificationResult(VERIFICATION_STATUSES.VERIFICATION_ERROR, {
          eventId: event.eventId,
          eventType: event.eventType,
          schemaVersion: event.schemaVersion,
          message: 'Failed to rebuild canonical audit evidence from current SQLite values'
        });
      }

      let localAnchor;
      try {
        localAnchor = repository.getAnchorByEventId(event.eventId);
      } catch {
        return verificationResult(VERIFICATION_STATUSES.VERIFICATION_ERROR, {
          eventId: event.eventId,
          eventKey,
          currentDatabaseHash,
          message: 'Failed to load local blockchain anchor metadata'
        });
      }

      // Local anchor metadata is operational state only. It can identify that
      // an event was never successfully anchored, but it is never the expected
      // integrity value for final verification.
      if (!localAnchor || localAnchor.anchorStatus !== 'anchored') {
        return verificationResult(VERIFICATION_STATUSES.NOT_ANCHORED, {
          eventId: event.eventId,
          eventKey,
          currentDatabaseHash,
          eventType: event.eventType,
          schemaVersion: event.schemaVersion,
          localAnchorStatus: localAnchor ? localAnchor.anchorStatus : null
        });
      }

      const blockchainAnchor = await blockchainAdapter.getAnchor(eventKey);
      if (!blockchainAnchor.ok) {
        return verificationResult(mapAdapterStatus(blockchainAnchor), {
          eventId: event.eventId,
          eventKey,
          currentDatabaseHash,
          eventType: event.eventType,
          schemaVersion: event.schemaVersion,
          localAnchorStatus: localAnchor.anchorStatus,
          adapterCode: blockchainAnchor.code
        });
      }

      const blockchainHash = blockchainAnchor.proof.eventHash;
      const verified = currentDatabaseHash === blockchainHash;

      return verificationResult(
        verified ? VERIFICATION_STATUSES.VERIFIED : VERIFICATION_STATUSES.TAMPERED,
        {
          eventId: event.eventId,
          eventKey,
          currentDatabaseHash,
          blockchainHash,
          eventType: event.eventType,
          schemaVersion: event.schemaVersion,
          chainId: blockchainAnchor.chainId || localAnchor.chainId || null,
          contractAddress: blockchainAnchor.contractAddress || localAnchor.contractAddress || null,
          transactionHash: localAnchor.transactionHash || null,
          blockNumber: localAnchor.blockNumber || null,
          proofSequence: blockchainAnchor.proof.sequence,
          localAnchorStatus: localAnchor.anchorStatus
        }
      );
    }
  };
}

module.exports = {
  VERIFICATION_STATUSES,
  createVerificationService
};
