/**
 * MedBlock-Share: Genuine Hardhat EVM JSON-RPC Integration Test
 * Launches a real Hardhat JSON-RPC node, connects BlockchainEngine to deployed
 * MedBlockRegistry.sol, and executes real Solidity transactions end-to-end.
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const { spawn } = require('child_process');
const path = require('path');
const fs = require('fs');
const os = require('os');
const { ethers } = require('ethers');
const { BlockchainEngine } = require('../server/blockchain_engine.js');
const { MedBlockPipelineJS } = require('../crypto_pre/bbs98.js');

const ROOT_DIR = path.resolve(__dirname, '..');
const EVM_PORT = 18545;
const RPC_URL = `http://127.0.0.1:${EVM_PORT}`;

async function waitForRpc(url, timeoutMs = 25000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] })
      });
      if (res.ok) return true;
    } catch (e) {}
    await new Promise((r) => setTimeout(r, 350));
  }
  throw new Error(`Hardhat JSON-RPC node failed to start at ${url}`);
}

test('Real Solidity MedBlockRegistry.sol JSON-RPC Contract Integration', async () => {
  const hhCli = path.join(ROOT_DIR, 'node_modules/hardhat/internal/cli/cli.js');
  const nodeProc = spawn(process.execPath, [hhCli, 'node', '--hostname', '127.0.0.1', '--port', String(EVM_PORT)], {
    cwd: ROOT_DIR,
    stdio: ['ignore', 'pipe', 'pipe']
  });

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'medblock-evm-'));
  try {
    await waitForRpc(RPC_URL);

    const stateFile = path.join(tmpDir, 'blockchain_state.json');
    const deploymentFile = path.join(tmpDir, 'contract_deployment.json');
    const bc = new BlockchainEngine({ stateFile, deploymentFile, rpcUrl: RPC_URL });

    const conn = await bc.connectContract({ rpcUrl: RPC_URL, autoDeploy: true, strict: true });
    assert.equal(conn.connected, true);
    assert.equal(conn.mode, 'EVM_CONTRACT_CONNECTED');
    assert.ok(ethers.isAddress(conn.contractAddress));

    const pipeline = new MedBlockPipelineJS();
    const alice = pipeline.bbs98.generateKeypair();
    const bob = pipeline.bbs98.generateKeypair();
    const rk = pipeline.bbs98.generateRekey(alice.sk, bob.sk);
    const enc = pipeline.encryptMedicalRecord(Buffer.from('SOLIDITY_EVM_E2E_RECORD'), alice.pk);

    // 1. Real on-chain registerRecord
    const recId = 'EHR-EVM-' + Date.now();
    const regEv = await bc.registerRecordAsync({
      caller: bc.accounts.patient,
      recordId: recId,
      ipfsCID: 'QmRealOnChainTestCID1234567890abcdef',
      dataHash: '0x' + enc.dataHash,
      recordType: 'DICOM_CARDIAC_CT_SCAN',
      c1: enc.c1,
      c2: enc.c2
    });
    assert.equal(regEv.onChain, true);
    assert.ok(regEv.txHash && regEv.txHash.startsWith('0x'));
    assert.ok(regEv.gasUsed > 21000);

    // 2. Real on-chain consent grant & getter (never exposes raw rk)
    const grantEv = await bc.grantDoctorConsentAsync({
      caller: bc.accounts.patient,
      doctor: bc.accounts.doctor,
      reEncryptionKey: rk
    });
    assert.equal(grantEv.onChain, true);
    const onChainConsent = await bc.getDoctorConsentAsync(bc.accounts.patient, bc.accounts.doctor);
    assert.equal(onChainConsent.isAuthorized, true);
    assert.notEqual(onChainConsent.delegationHash, rk);

    // 3. Real on-chain non-reverting tamperProtectedUpdate
    const tamperRes = await bc.tamperProtectedUpdateAsync({
      caller: bc.accounts.attacker,
      recordId: recId,
      newCID: 'QmAttackerTamperCID000000000000000000',
      newDataHash: '0xdeadbeef1337badc0de',
      proxyGatewayIP: '194.26.29.112:8080 (Tor-Exit)',
      attackVector: 'UNAUTHORIZED_RECORD_OVERWRITE_INJECTION',
      signatureValid: false
    });
    assert.equal(tamperRes.tamperNeutralized, true);
    assert.equal(tamperRes.event.onChain, true);
    assert.equal(tamperRes.event.eventName, 'UnauthorizedTamperAttempt');

    // Verify CID remained unchanged directly on the Solidity contract
    const patientSigner = await bc._getSignerFor(bc.accounts.patient);
    const contractRec = await bc.contract.connect(patientSigner).getRecord(recId);
    assert.equal(contractRec.ipfsCID, 'QmRealOnChainTestCID1234567890abcdef');

    // 4. Real on-chain quarantine & emergency SOS
    const qEv = await bc.quarantineRecordAsync({
      caller: bc.accounts.patient,
      recordId: recId,
      reason: 'On-chain tamper audit quarantine'
    });
    assert.equal(qEv.onChain, true);

    const sosEv = await bc.dispatchEmergencySOSAsync({
      patient: bc.accounts.patient,
      doctor: bc.accounts.doctor,
      telemetryCID: 'QmSOS-LIVE-TEST'
    });
    assert.equal(sosEv.onChain, true);

    // 5. Revoke consent clears both consent and emergency access on-chain
    const revEv = await bc.revokeDoctorConsentAsync({
      caller: bc.accounts.patient,
      doctor: bc.accounts.doctor
    });
    assert.equal(revEv.onChain, true);
    const revokedConsent = await bc.getDoctorConsentAsync(bc.accounts.patient, bc.accounts.doctor);
    assert.equal(revokedConsent.isAuthorized, false);

    // 6. Re-attach a fresh BlockchainEngine to the SAME live deployed contract address
    const bcReloaded = new BlockchainEngine({
      stateFile: path.join(tmpDir, 'empty_state.json'),
      deploymentFile,
      rpcUrl: RPC_URL
    });
    const reConn = await bcReloaded.connectContract({ rpcUrl: RPC_URL, autoDeploy: false, strict: true });
    assert.equal(reConn.contractAddress, conn.contractAddress);
    const idsOnChain = await bcReloaded.contract.getPatientRecords(bc.accounts.patient);
    assert.ok(idsOnChain.includes(recId));
  } finally {
    if (process.platform === 'win32') {
      spawn('taskkill', ['/pid', String(nodeProc.pid), '/f', '/t'], { stdio: 'ignore' });
    } else if (!nodeProc.killed) {
      nodeProc.kill('SIGTERM');
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
