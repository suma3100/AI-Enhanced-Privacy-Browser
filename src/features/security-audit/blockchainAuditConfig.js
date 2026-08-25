const path = require('path');

const DEFAULT_CONTRACT_ARTIFACT_PATH = path.resolve(
  __dirname,
  '../../../blockchain/artifacts/contracts/SecureSphereSecurityAudit.sol/SecureSphereSecurityAudit.json'
);

function readBlockchainAuditConfig(overrides = {}) {
  return {
    rpcUrl: overrides.rpcUrl || process.env.SECURESPHERE_AUDIT_RPC_URL || 'http://127.0.0.1:8545',
    contractAddress: overrides.contractAddress || process.env.SECURESPHERE_AUDIT_CONTRACT_ADDRESS || '',
    writerPrivateKey: overrides.writerPrivateKey || process.env.SECURESPHERE_AUDIT_WRITER_PRIVATE_KEY || '',
    expectedChainId: overrides.expectedChainId || process.env.SECURESPHERE_AUDIT_EXPECTED_CHAIN_ID || '31337',
    contractArtifactPath: overrides.contractArtifactPath ||
      process.env.SECURESPHERE_AUDIT_CONTRACT_ARTIFACT ||
      DEFAULT_CONTRACT_ARTIFACT_PATH
  };
}

module.exports = {
  DEFAULT_CONTRACT_ARTIFACT_PATH,
  readBlockchainAuditConfig
};
