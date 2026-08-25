// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

contract SecureSphereSecurityAudit {
    struct AuditProof {
        bytes32 eventKey;
        bytes32 eventHash;
        uint8 eventTypeCode;
        uint16 schemaVersion;
        uint64 occurredAt;
        uint64 sequence;
    }

    address public immutable owner;
    uint64 public auditCount;

    mapping(address => bool) public authorizedWriters;
    mapping(bytes32 => bool) private proofExistsByEventKey;
    mapping(bytes32 => AuditProof) private proofsByEventKey;
    mapping(uint64 => bytes32) public eventKeyBySequence;

    event AuthorizedWriterSet(address indexed writer, bool authorized);
    event AuditAnchored(
        bytes32 indexed eventKey,
        bytes32 indexed eventHash,
        uint8 eventTypeCode,
        uint16 schemaVersion,
        uint64 occurredAt,
        uint64 sequence,
        address indexed writer
    );

    error NotOwner();
    error NotAuthorizedWriter();
    error InvalidWriter();
    error InvalidEventKey();
    error InvalidEventHash();
    error InvalidEventTypeCode();
    error InvalidSchemaVersion();
    error InvalidOccurredAt();
    error AuditProofAlreadyExists(bytes32 eventKey);
    error AuditProofNotFound(bytes32 eventKey);

    modifier onlyOwner() {
        if (msg.sender != owner) {
            revert NotOwner();
        }
        _;
    }

    modifier onlyAuthorizedWriter() {
        if (!authorizedWriters[msg.sender]) {
            revert NotAuthorizedWriter();
        }
        _;
    }

    constructor(address initialWriter) {
        owner = msg.sender;
        authorizedWriters[msg.sender] = true;
        emit AuthorizedWriterSet(msg.sender, true);

        if (initialWriter != address(0) && initialWriter != msg.sender) {
            authorizedWriters[initialWriter] = true;
            emit AuthorizedWriterSet(initialWriter, true);
        }
    }

    function setAuthorizedWriter(address writer, bool authorized) external onlyOwner {
        if (writer == address(0)) {
            revert InvalidWriter();
        }

        authorizedWriters[writer] = authorized;
        emit AuthorizedWriterSet(writer, authorized);
    }

    function anchorAuditProof(
        bytes32 eventKey,
        bytes32 eventHash,
        uint8 eventTypeCode,
        uint16 schemaVersion,
        uint64 occurredAt
    ) external onlyAuthorizedWriter returns (uint64 sequence) {
        if (eventKey == bytes32(0)) {
            revert InvalidEventKey();
        }
        if (eventHash == bytes32(0)) {
            revert InvalidEventHash();
        }
        if (eventTypeCode == 0 || eventTypeCode > 8) {
            revert InvalidEventTypeCode();
        }
        if (schemaVersion == 0) {
            revert InvalidSchemaVersion();
        }
        if (occurredAt == 0) {
            revert InvalidOccurredAt();
        }
        if (proofExistsByEventKey[eventKey]) {
            revert AuditProofAlreadyExists(eventKey);
        }

        sequence = auditCount + 1;
        auditCount = sequence;

        proofsByEventKey[eventKey] = AuditProof({
            eventKey: eventKey,
            eventHash: eventHash,
            eventTypeCode: eventTypeCode,
            schemaVersion: schemaVersion,
            occurredAt: occurredAt,
            sequence: sequence
        });
        proofExistsByEventKey[eventKey] = true;
        eventKeyBySequence[sequence] = eventKey;

        emit AuditAnchored(
            eventKey,
            eventHash,
            eventTypeCode,
            schemaVersion,
            occurredAt,
            sequence,
            msg.sender
        );
    }

    function hasAuditProof(bytes32 eventKey) external view returns (bool) {
        return proofExistsByEventKey[eventKey];
    }

    function getAuditProof(bytes32 eventKey) external view returns (AuditProof memory proof) {
        if (!proofExistsByEventKey[eventKey]) {
            revert AuditProofNotFound(eventKey);
        }

        return proofsByEventKey[eventKey];
    }
}
