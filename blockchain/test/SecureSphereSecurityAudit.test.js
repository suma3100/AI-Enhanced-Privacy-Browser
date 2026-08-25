const assert = require('assert');
const { ethers } = require('hardhat');

const ZERO_BYTES32 = '0x0000000000000000000000000000000000000000000000000000000000000000';

function bytes32(label) {
  return ethers.id(label);
}

async function deployAuditContract() {
  const [owner, writer, unauthorized] = await ethers.getSigners();
  const factory = await ethers.getContractFactory('SecureSphereSecurityAudit');
  const contract = await factory.deploy(writer.address);
  await contract.waitForDeployment();
  return { contract, owner, writer, unauthorized };
}

async function expectRevert(promise, expectedReason) {
  try {
    await promise;
  } catch (error) {
    assert.match(error.message, expectedReason);
    return;
  }

  assert.fail('Expected transaction to revert');
}

async function anchor(contract, signer, overrides = {}) {
  const eventKey = overrides.eventKey || bytes32('securesphere:audit-event:1');
  const eventHash = overrides.eventHash || bytes32('canonical-event-hash:1');
  const eventTypeCode = overrides.eventTypeCode || 1;
  const schemaVersion = overrides.schemaVersion || 1;
  const occurredAt = overrides.occurredAt || 1787668800;

  const tx = await contract
    .connect(signer)
    .anchorAuditProof(eventKey, eventHash, eventTypeCode, schemaVersion, occurredAt);
  const receipt = await tx.wait();

  return {
    eventKey,
    eventHash,
    eventTypeCode,
    schemaVersion,
    occurredAt,
    receipt
  };
}

describe('SecureSphereSecurityAudit', function () {
  it('deploys with owner and initial authorized writer', async function () {
    const { contract, owner, writer, unauthorized } = await deployAuditContract();

    assert.strictEqual(await contract.owner(), owner.address);
    assert.strictEqual(await contract.authorizedWriters(owner.address), true);
    assert.strictEqual(await contract.authorizedWriters(writer.address), true);
    assert.strictEqual(await contract.authorizedWriters(unauthorized.address), false);
    assert.strictEqual(await contract.auditCount(), 0n);
  });

  it('lets only the owner manage authorized writers', async function () {
    const { contract, owner, writer, unauthorized } = await deployAuditContract();

    await expectRevert(
      contract.connect(writer).setAuthorizedWriter(unauthorized.address, true),
      /NotOwner/
    );

    await contract.connect(owner).setAuthorizedWriter(unauthorized.address, true);
    assert.strictEqual(await contract.authorizedWriters(unauthorized.address), true);

    await contract.connect(owner).setAuthorizedWriter(unauthorized.address, false);
    assert.strictEqual(await contract.authorizedWriters(unauthorized.address), false);

    await expectRevert(
      contract.connect(owner).setAuthorizedWriter(ethers.ZeroAddress, true),
      /InvalidWriter/
    );
  });

  it('rejects unauthorized anchoring', async function () {
    const { contract, unauthorized } = await deployAuditContract();

    await expectRevert(
      contract
        .connect(unauthorized)
        .anchorAuditProof(bytes32('event-key'), bytes32('event-hash'), 1, 1, 1787668800),
      /NotAuthorizedWriter/
    );
  });

  it('anchors and retrieves an audit proof with explicit existence checking', async function () {
    const { contract, writer } = await deployAuditContract();
    const anchored = await anchor(contract, writer);

    assert.strictEqual(await contract.hasAuditProof(anchored.eventKey), true);
    assert.strictEqual(await contract.hasAuditProof(bytes32('missing')), false);

    const proof = await contract.getAuditProof(anchored.eventKey);
    assert.strictEqual(proof.eventKey, anchored.eventKey);
    assert.strictEqual(proof.eventHash, anchored.eventHash);
    assert.strictEqual(proof.eventTypeCode, BigInt(anchored.eventTypeCode));
    assert.strictEqual(proof.schemaVersion, BigInt(anchored.schemaVersion));
    assert.strictEqual(proof.occurredAt, BigInt(anchored.occurredAt));
    assert.strictEqual(proof.sequence, 1n);
    assert.strictEqual(await contract.auditCount(), 1n);
    assert.strictEqual(await contract.eventKeyBySequence(1), anchored.eventKey);
  });

  it('emits AuditAnchored with minimal non-sensitive metadata', async function () {
    const { contract, writer } = await deployAuditContract();
    const eventKey = bytes32('event-key:event');
    const eventHash = bytes32('hash:event');

    await assert.doesNotReject(async () => {
      const tx = await contract.connect(writer).anchorAuditProof(eventKey, eventHash, 1, 1, 1787668800);
      const receipt = await tx.wait();
      const event = receipt.logs
        .map((log) => {
          try {
            return contract.interface.parseLog(log);
          } catch {
            return null;
          }
        })
        .find((parsed) => parsed && parsed.name === 'AuditAnchored');

      assert.ok(event);
      assert.strictEqual(event.args.eventKey, eventKey);
      assert.strictEqual(event.args.eventHash, eventHash);
      assert.strictEqual(event.args.eventTypeCode, 1n);
      assert.strictEqual(event.args.schemaVersion, 1n);
      assert.strictEqual(event.args.occurredAt, 1787668800n);
      assert.strictEqual(event.args.sequence, 1n);
      assert.strictEqual(event.args.writer, writer.address);
    });
  });

  it('rejects duplicate event keys and remains append-only', async function () {
    const { contract, writer } = await deployAuditContract();
    const eventKey = bytes32('duplicate-event');
    const originalHash = bytes32('original-hash');
    const changedHash = bytes32('changed-hash');

    await anchor(contract, writer, { eventKey, eventHash: originalHash });

    await expectRevert(
      contract.connect(writer).anchorAuditProof(eventKey, changedHash, 1, 1, 1787668801),
      /AuditProofAlreadyExists/
    );

    const proof = await contract.getAuditProof(eventKey);
    assert.strictEqual(proof.eventHash, originalHash);
    assert.strictEqual(proof.sequence, 1n);
    assert.strictEqual(await contract.auditCount(), 1n);
  });

  it('maintains independent sequence entries for multiple audit proofs', async function () {
    const { contract, writer } = await deployAuditContract();
    const first = await anchor(contract, writer, {
      eventKey: bytes32('event-key:1'),
      eventHash: bytes32('event-hash:1'),
      eventTypeCode: 1
    });
    const second = await anchor(contract, writer, {
      eventKey: bytes32('event-key:2'),
      eventHash: bytes32('event-hash:2'),
      eventTypeCode: 7,
      occurredAt: 1787668900
    });

    assert.strictEqual(await contract.auditCount(), 2n);
    assert.strictEqual(await contract.eventKeyBySequence(1), first.eventKey);
    assert.strictEqual(await contract.eventKeyBySequence(2), second.eventKey);
    assert.strictEqual((await contract.getAuditProof(first.eventKey)).sequence, 1n);
    assert.strictEqual((await contract.getAuditProof(second.eventKey)).sequence, 2n);
  });

  it('distinguishes missing proofs from zero-value mapping defaults', async function () {
    const { contract } = await deployAuditContract();
    const missingKey = bytes32('missing-proof');

    assert.strictEqual(await contract.hasAuditProof(missingKey), false);
    await expectRevert(contract.getAuditProof(missingKey), /AuditProofNotFound/);
  });

  it('rejects invalid proof fields', async function () {
    const { contract, writer } = await deployAuditContract();

    await expectRevert(
      contract.connect(writer).anchorAuditProof(ZERO_BYTES32, bytes32('hash'), 1, 1, 1787668800),
      /InvalidEventKey/
    );
    await expectRevert(
      contract.connect(writer).anchorAuditProof(bytes32('key'), ZERO_BYTES32, 1, 1, 1787668800),
      /InvalidEventHash/
    );
    await expectRevert(
      contract.connect(writer).anchorAuditProof(bytes32('key'), bytes32('hash'), 0, 1, 1787668800),
      /InvalidEventTypeCode/
    );
    await expectRevert(
      contract.connect(writer).anchorAuditProof(bytes32('key'), bytes32('hash'), 9, 1, 1787668800),
      /InvalidEventTypeCode/
    );
    await expectRevert(
      contract.connect(writer).anchorAuditProof(bytes32('key'), bytes32('hash'), 1, 0, 1787668800),
      /InvalidSchemaVersion/
    );
    await expectRevert(
      contract.connect(writer).anchorAuditProof(bytes32('key'), bytes32('hash'), 1, 1, 0),
      /InvalidOccurredAt/
    );
  });

  it('does not expose update or delete functions in the ABI', async function () {
    const { contract } = await deployAuditContract();
    const functionNames = contract.interface.fragments
      .filter((fragment) => fragment.type === 'function')
      .map((fragment) => fragment.name);

    assert.strictEqual(functionNames.includes('updateAuditProof'), false);
    assert.strictEqual(functionNames.includes('deleteAuditProof'), false);
    assert.strictEqual(functionNames.includes('removeAuditProof'), false);
    assert.strictEqual(functionNames.includes('setAuditProof'), false);
  });
});
