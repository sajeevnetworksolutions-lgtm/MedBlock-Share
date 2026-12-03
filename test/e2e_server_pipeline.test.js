/**
 * MedBlock-Share: Comprehensive End-to-End Live Application Server Verification Test
 * Tests all HTTP endpoints and live workflows:
 *   1. Server boot & /api/health check
 *   2. Web client index.html delivery
 *   3. Patient & Doctor Registration
 *   4. Record Upload (AES-256-GCM + BBS98 + IPFS multihash)
 *   5. Consent Grant with BBS98 re-encryption key
 *   6. Proxy Transformation C_A -> C_B
 *   7. Doctor Decryption & Authentication Tag Verification
 *   8. Consent Revocation & Verification that access is blocked
 *   9. Tamper Attempt Simulation & Persistent Alert Event
 *  10. 1-Click Emergency SOS Trigger & Signaling Latency Check (< 380 ms)
 *  11. Doctor Accept Call, WebRTC Signal Exchange & Precaution Chat
 *  12. Graceful Server Teardown
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { ethers } = require('ethers');
const { startServer, server, activeSessions, DEMO_TOKENS, blockchain } = require('../server/app_server.js');
const { BlockchainEngine } = require('../server/blockchain_engine.js');
const { IPFSNode } = require('../server/ipfs_node.js');
const { MedBlockPipelineJS } = require('../crypto_pre/bbs98.js');

let testPort;
let serverInstance;

function httpRequest({ path, method = 'GET', headers = {}, body = null }) {
  return new Promise((resolve, reject) => {
    const reqHeaders = { ...headers };
    let postData = null;
    if (body) {
      postData = typeof body === 'string' ? body : JSON.stringify(body);
      reqHeaders['Content-Type'] = 'application/json';
      reqHeaders['Content-Length'] = Buffer.byteLength(postData);
    }

    const req = http.request(
      {
        hostname: '127.0.0.1',
        port: testPort,
        path,
        method,
        headers: reqHeaders
      },
      (res) => {
        let data = '';
        res.on('data', (chunk) => (data += chunk));
        res.on('end', () => {
          let json = null;
          try {
            json = JSON.parse(data);
          } catch (e) {}
          resolve({ status: res.statusCode, headers: res.headers, raw: data, json });
        });
      }
    );

    req.on('error', reject);
    if (postData) req.write(postData);
    req.end();
  });
}

test('Live Application Server Full End-to-End HTTP Pipeline', async (t) => {
  await t.test('1. Server Initialization & Boot', async () => {
    serverInstance = await startServer(0);
    testPort = serverInstance.address().port;
    assert.ok(testPort > 0, 'Server bound to ephemeral port');

    // Health check
    const res = await httpRequest({ path: '/api/health' });
    assert.equal(res.status, 200);
    assert.equal(res.json.status, 'ONLINE');
    assert.ok(res.json.smartContract.includes('Solidity 0.8.24'));
    assert.ok(res.json.preEngine.includes('BBS98'));
  });

  await t.test('2. Web Interface Static HTML Delivery', async () => {
    const res = await httpRequest({ path: '/' });
    assert.equal(res.status, 200);
    assert.ok(res.raw.includes('MedBlock-Share'));
    assert.ok(res.raw.includes('BBS98 Proxy Re-Encryption'));
  });

  await t.test('3. Patient and Doctor Registration', async () => {
    // Register Patient
    const pRes = await httpRequest({
      path: '/api/auth/register',
      method: 'POST',
      body: {
        address: '0x70997970C51812dc3A010C7d01b50e0d17dc79C8',
        role: 'patient',
        name: 'Jane Alice Doe'
      }
    });
    assert.equal(pRes.status, 200);
    assert.equal(pRes.json.success, true);
    assert.equal(pRes.json.profile.role, 'patient');

    // Register Doctor
    const dRes = await httpRequest({
      path: '/api/auth/register',
      method: 'POST',
      body: {
        address: '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC',
        role: 'doctor',
        name: 'Dr. Robert Smith (Cardiology)'
      }
    });
    assert.equal(dRes.status, 200);
    assert.equal(dRes.json.success, true);
    assert.equal(dRes.json.profile.role, 'doctor');
  });

  await t.test('3b. Cryptographic Wallet-Signature Authentication & Replay Prevention', async () => {
    const testWallet = ethers.Wallet.createRandom();

    // 1. Request single-use challenge nonce
    const nRes = await httpRequest({
      path: `/api/auth/nonce?address=${testWallet.address}`
    });
    assert.equal(nRes.status, 200);
    assert.equal(nRes.json.success, true);
    assert.ok(nRes.json.nonce);
    const nonce = nRes.json.nonce;

    // 2. Sign challenge message using wallet ECDSA private key
    const message = `MedBlock-Share Authentication Nonce: ${nonce}`;
    const signature = await testWallet.signMessage(message);

    // 3. Authenticate and obtain session token
    const lRes = await httpRequest({
      path: '/api/auth/login',
      method: 'POST',
      body: {
        address: testWallet.address,
        signature,
        nonce
      }
    });
    assert.equal(lRes.status, 200);
    assert.equal(lRes.json.success, true);
    assert.ok(lRes.json.token);

    // 4. Negative test: Replay attack prevention (nonce must be strictly single-use)
    const replayRes = await httpRequest({
      path: '/api/auth/login',
      method: 'POST',
      body: {
        address: testWallet.address,
        signature,
        nonce
      }
    });
    assert.equal(replayRes.status, 401);
    assert.ok(replayRes.json.error.includes('Invalid or expired'));

    // 5. Negative test: Forged identity (signature from wallet A claiming address B)
    const otherWallet = ethers.Wallet.createRandom();
    const nRes2 = await httpRequest({
      path: `/api/auth/nonce?address=${otherWallet.address}`
    });
    const nonce2 = nRes2.json.nonce;
    const forgedSig = await testWallet.signMessage(`MedBlock-Share Authentication Nonce: ${nonce2}`);
    const forgedRes = await httpRequest({
      path: '/api/auth/login',
      method: 'POST',
      body: {
        address: otherWallet.address,
        signature: forgedSig,
        nonce: nonce2
      }
    });
    assert.equal(forgedRes.status, 401);
  });

  await t.test('3c. Mandatory Authentication & Authorization Enforcement (Zero-Bypass)', async () => {
    // 1. Unauthenticated request rejection (Missing Bearer token -> 401)
    const noAuthUpload = await httpRequest({
      path: '/api/records/upload',
      method: 'POST',
      body: { recordId: 'UNAUTH-1' }
    });
    assert.equal(noAuthUpload.status, 401, 'Unauthenticated upload must return 401');
    assert.ok(noAuthUpload.json.error.includes('Authentication required'));

    const noAuthRecords = await httpRequest({ path: '/api/records' });
    assert.equal(noAuthRecords.status, 401, 'Unauthenticated records retrieval must return 401');

    const noAuthConsent = await httpRequest({
      path: '/api/consent/grant',
      method: 'POST',
      body: { doctor: '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC' }
    });
    assert.equal(noAuthConsent.status, 401, 'Unauthenticated consent grant must return 401');

    const noAuthRevoke = await httpRequest({
      path: '/api/consent/revoke',
      method: 'POST',
      body: { doctor: '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC' }
    });
    assert.equal(noAuthRevoke.status, 401, 'Unauthenticated consent revoke must return 401');

    const noAuthTransform = await httpRequest({
      path: '/api/crypto/proxy-transform',
      method: 'POST',
      body: { recordId: 'REC-1' }
    });
    assert.equal(noAuthTransform.status, 401, 'Unauthenticated proxy transform must return 401');

    const noAuthDecrypt = await httpRequest({
      path: '/api/crypto/doctor-decrypt',
      method: 'POST',
      body: { recordId: 'REC-1' }
    });
    assert.equal(noAuthDecrypt.status, 401, 'Unauthenticated doctor decrypt must return 401');

    const noAuthSOS = await httpRequest({
      path: '/api/sos/trigger',
      method: 'POST',
      body: { acuteRisk: 'CARDIAC_ARREST' }
    });
    assert.equal(noAuthSOS.status, 401, 'Unauthenticated SOS trigger must return 401');

    // 2. Invalid bearer token rejection (Unknown token -> 401)
    const invalidTokenRes = await httpRequest({
      path: '/api/records/upload',
      method: 'POST',
      headers: { 'Authorization': 'Bearer invalid-token-xyz-12345' },
      body: { recordId: 'INVALID-TOKEN-REC' }
    });
    assert.equal(invalidTokenRes.status, 401);
    assert.ok(invalidTokenRes.json.error.includes('invalid or unknown session token'));

    // 3. Expired session token rejection (Expired token -> 401 and token purged)
    const expiredToken = "test-expired-token-" + Date.now();
    activeSessions.set(expiredToken, {
      address: '0x70997970c51812dc3a010c7d01b50e0d17dc79c8',
      role: 'patient',
      expiresAt: Date.now() - 10000 // Expired 10 seconds ago
    });
    const expiredRes = await httpRequest({
      path: '/api/records',
      headers: { 'Authorization': `Bearer ${expiredToken}` }
    });
    assert.equal(expiredRes.status, 401);
    assert.ok(expiredRes.json.error.includes('expired'));
    assert.ok(!activeSessions.has(expiredToken), 'Expired token must be purged');

    // 4. Mismatched Identity: Patient A attempting to register/upload record for Patient B -> 403 Forbidden
    const mismatchedUpload = await httpRequest({
      path: '/api/records/upload',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${DEMO_TOKENS.patient}` }, // Alice
      body: {
        recordId: 'SPOOF-REC-01',
        patient: '0x90F79bf6EB2c4f870365E785982E1f101E93b906', // Eve
        content: 'Malicious spoofed record'
      }
    });
    assert.equal(mismatchedUpload.status, 403, 'Mismatched patient identity must return 403');
    assert.ok(mismatchedUpload.json.error.includes('different patient address'));

    // 5. Mismatched Identity: Doctor session attempting to grant patient consent -> 403 Forbidden
    const doctorConsentSpoof = await httpRequest({
      path: '/api/consent/grant',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${DEMO_TOKENS.doctor}` }, // Bob
      body: {
        patient: '0x70997970C51812dc3A010C7d01b50e0d17dc79C8', // Claiming Alice
        doctor: '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC'
      }
    });
    assert.equal(doctorConsentSpoof.status, 403, 'Doctor cannot grant consent on behalf of patient');

    // 6. Public endpoints remain accessible without authentication
    const healthRes = await httpRequest({ path: '/api/health' });
    assert.equal(healthRes.status, 200, 'Public /api/health must remain accessible without auth');
    assert.equal(healthRes.json.executionMode, 'LOCAL_SIMULATION_TESTBED');

    const benchRes = await httpRequest({ path: '/api/benchmark' });
    assert.equal(benchRes.status, 200, 'Public /api/benchmark must remain accessible without auth');
  });

  await t.test('3d. Fine-Grained Authorization, Role Spoofing Rejection & Quarantine Ownership Enforcement', async () => {
    // Seed authenticated sessions for an unrelated user, a second doctor, and the security sentinel
    const UNRELATED_TOKEN = "test-token-unrelated-eve-" + Date.now();
    activeSessions.set(UNRELATED_TOKEN, {
      address: '0x90f79bf6eb2c4f870365e785982e1f101e93b906',
      role: 'patient',
      expiresAt: Date.now() + 7200000
    });

    const DOCTOR_CHARLIE_TOKEN = "test-token-doctor-charlie-" + Date.now();
    activeSessions.set(DOCTOR_CHARLIE_TOKEN, {
      address: '0x2222222222222222222222222222222222222222',
      role: 'doctor',
      expiresAt: Date.now() + 7200000
    });

    const SENTINEL_TOKEN = "test-token-sentinel-" + Date.now();
    activeSessions.set(SENTINEL_TOKEN, {
      address: '0x15d34aaf54267db7d7c367839aaf71a00a2c6a65', // Sentinel
      role: 'sentinel',
      expiresAt: Date.now() + 7200000
    });

    // 1. /api/crypto/proxy-transform: Doctor impersonation rejection & role enforcement
    const impersonateDoctorRes = await httpRequest({
      path: '/api/crypto/proxy-transform',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${DOCTOR_CHARLIE_TOKEN}` },
      body: {
        recordId: 'EHR-2026-9041',
        doctor: '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC' // Doctor Bob
      }
    });
    assert.equal(impersonateDoctorRes.status, 403);
    assert.ok(impersonateDoctorRes.json.error.includes('cannot impersonate another doctor'));

    const patientTransformRes = await httpRequest({
      path: '/api/crypto/proxy-transform',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${DEMO_TOKENS.patient}` },
      body: { recordId: 'EHR-2026-9041' }
    });
    assert.equal(patientTransformRes.status, 403);
    assert.ok(patientTransformRes.json.error.includes('only authorized doctors can execute'));

    // 2. /api/sos/signal: Legitimate participant verification
    const unrelatedSignalRes = await httpRequest({
      path: '/api/sos/signal',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${UNRELATED_TOKEN}` },
      body: {
        callId: 'CALL-9014',
        signal: { type: 'offer', sdp: 'fake-sdp' }
      }
    });
    assert.equal(unrelatedSignalRes.status, 403);
    assert.ok(unrelatedSignalRes.json.error.includes('not a participant in this emergency call'));

    const nonExistentSignalRes = await httpRequest({
      path: '/api/sos/signal',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${DEMO_TOKENS.patient}` },
      body: { callId: 'CALL-NONEXISTENT', signal: {} }
    });
    assert.equal(nonExistentSignalRes.status, 404);

    // 3. /api/sos/terminate: Authorization verification
    const unrelatedTermRes = await httpRequest({
      path: '/api/sos/terminate',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${UNRELATED_TOKEN}` },
      body: { callId: 'CALL-9014', reason: 'UNAUTHORIZED_ATTEMPT' }
    });
    assert.equal(unrelatedTermRes.status, 403);
    assert.ok(unrelatedTermRes.json.error.includes('not authorized to terminate'));

    const nonExistentTermRes = await httpRequest({
      path: '/api/sos/terminate',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${DEMO_TOKENS.patient}` },
      body: { callId: 'CALL-NONEXISTENT' }
    });
    assert.equal(nonExistentTermRes.status, 404);

    // 4. /api/sos/precaution: Sender identity & role derivation exclusively from session
    const unrelatedPrecautionRes = await httpRequest({
      path: '/api/sos/precaution',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${UNRELATED_TOKEN}` },
      body: { callId: 'CALL-9014', message: 'Intruder message' }
    });
    assert.equal(unrelatedPrecautionRes.status, 403);

    const spoofRolePrecautionRes = await httpRequest({
      path: '/api/sos/precaution',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${DEMO_TOKENS.patient}` }, // Alice (patient)
      body: {
        callId: 'CALL-9014',
        sender: '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC', // Claiming Doctor Bob
        senderRole: 'doctor', // Spoofing doctor role
        message: 'Forged clinician directive'
      }
    });
    assert.equal(spoofRolePrecautionRes.status, 200);
    // Verified: Server derived role & sender strictly from session, ignoring request body spoofing!
    assert.equal(spoofRolePrecautionRes.json.msg.senderRole, 'patient', 'Role must be derived strictly as patient');
    assert.equal(spoofRolePrecautionRes.json.msg.sender, '0x70997970c51812dc3a010c7d01b50e0d17dc79c8', 'Sender must match session address');

    // 5. /api/tamper/quarantine: Enforce explicit ownership or sentinel authorization
    const doctorQuarantineRes = await httpRequest({
      path: '/api/tamper/quarantine',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${DEMO_TOKENS.doctor}` }, // Doctor Bob
      body: { recordId: 'EHR-2026-9041', reason: 'Doctor trying to quarantine' }
    });
    assert.equal(doctorQuarantineRes.status, 403, 'Doctor must not have blanket quarantine permission');
    assert.ok(doctorQuarantineRes.json.error.includes('only the patient record owner or designated security sentinel'));

    const nonExistentQuarantineRes = await httpRequest({
      path: '/api/tamper/quarantine',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${DEMO_TOKENS.patient}` },
      body: { recordId: 'EHR-NONEXISTENT' }
    });
    assert.equal(nonExistentQuarantineRes.status, 404);

    const sentinelQuarantineRes = await httpRequest({
      path: '/api/tamper/quarantine',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${SENTINEL_TOKEN}` },
      body: { recordId: 'EHR-2026-9041', reason: 'Sentinel automated quarantine' }
    });
    assert.equal(sentinelQuarantineRes.status, 200, 'Sentinel must be authorized to quarantine');
    assert.equal(sentinelQuarantineRes.json.success, true);

    // 6. Demo re-encryption-key fallback restrictions
    const missingRekeyNonDemoRes = await httpRequest({
      path: '/api/consent/grant',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${DEMO_TOKENS.patient}` },
      body: {
        patient: '0x70997970C51812dc3A010C7d01b50e0d17dc79C8',
        doctor: '0x2222222222222222222222222222222222222222' // Non-demo Doctor Charlie
        // No reEncryptionKey provided
      }
    });
    assert.equal(missingRekeyNonDemoRes.status, 400);
    assert.ok(missingRekeyNonDemoRes.json.error.includes('client-generated PRE re-encryption key is mandatory'));
  });

  await t.test('3e. Compromised Legacy Token Revocation, Path Traversal, Malformed JSON & Hijack Prevention', async () => {
    // 1. Compromised legacy static bearer tokens must be strictly rejected
    const legacyPatientRes = await httpRequest({
      path: '/api/records',
      headers: { 'Authorization': 'Bearer demo-token-patient-alice-90214' }
    });
    assert.equal(legacyPatientRes.status, 401);
    assert.ok(legacyPatientRes.json.error.includes('revoked'));

    const legacyDoctorRes = await httpRequest({
      path: '/api/records',
      headers: { 'Authorization': 'Bearer demo-token-doctor-bob-cardiology-771' }
    });
    assert.equal(legacyDoctorRes.status, 401);

    // 2. Demo credentials and bootstrap must be rejected outside LOCAL_SIMULATION_TESTBED
    const tempDemoToken = 'temp-demo-isolation-check-' + Date.now();
    activeSessions.set(tempDemoToken, {
      address: '0x70997970c51812dc3a010c7d01b50e0d17dc79c8',
      role: 'patient',
      isDemo: true,
      expiresAt: Date.now() + 7200000
    });
    const prevMode = blockchain.executionMode;
    blockchain.executionMode = 'PRODUCTION_MAINNET';
    try {
      const blockedDemoUse = await httpRequest({
        path: '/api/records',
        headers: { 'Authorization': `Bearer ${tempDemoToken}` }
      });
      assert.equal(blockedDemoUse.status, 403);
      assert.ok(blockedDemoUse.json.error.includes('outside local simulation testbed'));

      const blockedBootstrap = await httpRequest({
        path: '/api/auth/demo-session',
        method: 'POST',
        body: { role: 'patient' }
      });
      assert.equal(blockedBootstrap.status, 403);
    } finally {
      blockchain.executionMode = prevMode;
    }

    // 3. Path traversal rejection on static server
    const traversalRes = await httpRequest({ path: '/../../package.json' });
    assert.equal(traversalRes.status, 403);
    const dotfileRes = await httpRequest({ path: '/.env' });
    assert.equal(dotfileRes.status, 403);

    // 4. Malformed JSON rejection (400 instead of silent fallback)
    const badJsonRes = await httpRequest({
      path: '/api/auth/register',
      method: 'POST',
      body: '{"broken_json": '
    });
    assert.equal(badJsonRes.status, 400);

    // 5. Unauthenticated profile hijack rejection
    const hijackRes = await httpRequest({
      path: '/api/auth/register',
      method: 'POST',
      body: {
        address: '0x70997970C51812dc3A010C7d01b50e0d17dc79C8', // Alice
        role: 'doctor' // Trying to flip Alice to doctor without auth
      }
    });
    assert.equal(hijackRes.status, 409);

    // 6. Unauthenticated /api/tamper/simulate must be rejected
    const unauthTamperRes = await httpRequest({
      path: '/api/tamper/simulate',
      method: 'POST',
      body: { recordId: 'EHR-2026-9041' }
    });
    assert.equal(unauthTamperRes.status, 401);

    // 7. Static HTML must NOT contain hardcoded legacy demo tokens
    const htmlRes = await httpRequest({ path: '/' });
    assert.ok(!htmlRes.raw.includes('demo-token-patient-alice-90214'));
    assert.ok(!htmlRes.raw.includes('demo-token-doctor-bob-cardiology-771'));
  });

  let createdRecordId;
  let createdIPFSCID;
  await t.test('4. Medical Record Creation & Hybrid Encryption (AES-GCM + BBS98 + IPFS)', async () => {
    const res = await httpRequest({
      path: '/api/records/upload',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${DEMO_TOKENS.patient}` },
      body: {
        recordId: 'EHR-LIVE-TEST-001',
        patient: '0x70997970C51812dc3A010C7d01b50e0d17dc79C8',
        recordType: 'CARDIOLOGY_ECG',
        content: JSON.stringify({
          diagnosis: 'Acute Coronary Syndrome - STEMI',
          troponin: '14.2 ng/mL',
          heartRate: 118,
          timestamp: Date.now()
        })
      }
    });

    assert.equal(res.status, 200);
    assert.equal(res.json.success, true);
    assert.ok(res.json.ipfsCID.startsWith('Qm'));
    assert.ok(res.json.encryptionMetadata.iv);
    assert.ok(res.json.encryptionMetadata.tag);
    assert.ok(res.json.encryptionMetadata.c1);
    assert.ok(res.json.encryptionMetadata.c2);
    createdRecordId = res.json.recordId;
    createdIPFSCID = res.json.ipfsCID;
  });

  await t.test('4b. Storage Adapter Restart Resilience & Metadata Persistence', async () => {
    // Instantiate a brand-new IPFSNode instance simulating a server cold-start / restart
    const path = require('path');
    const freshIPFS = new IPFSNode(path.join(__dirname, '../data/ipfs_chunks'));
    
    // Verify ciphertext and metadata are intact after cold load
    const data = await freshIPFS.cat(createdIPFSCID);
    assert.ok(data && data.length > 0);
    const meta = freshIPFS.getMetadata(createdIPFSCID);
    assert.ok(meta.iv, 'IV must persist across storage adapter restart');
    assert.ok(meta.tag, 'Authentication tag must persist across storage adapter restart');
  });

  await t.test('5. Doctor Access without Consent is Blocked (403)', async () => {
    const res = await httpRequest({
      path: '/api/crypto/proxy-transform',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${DEMO_TOKENS.doctor}` },
      body: {
        recordId: createdRecordId,
        doctor: '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC'
      }
    });
    assert.equal(res.status, 403);
    assert.ok(res.json.error.includes('lacks active patient consent'));
  });

  await t.test('6. Consent Grant with BBS98 Re-Encryption Key', async () => {
    const res = await httpRequest({
      path: '/api/consent/grant',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${DEMO_TOKENS.patient}` },
      body: {
        patient: '0x70997970C51812dc3A010C7d01b50e0d17dc79C8',
        doctor: '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC'
      }
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.success, true);
    assert.ok(res.json.event);
    assert.equal(res.json.event.reEncryptionKey, undefined, 'Must NEVER expose raw re-encryption key');
  });

  await t.test('7. PRE Proxy Transformation C_A -> C_B & Doctor Decryption', async () => {
    // 1. Transform
    const tRes = await httpRequest({
      path: '/api/crypto/proxy-transform',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${DEMO_TOKENS.doctor}` },
      body: {
        recordId: createdRecordId,
        doctor: '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC'
      }
    });
    assert.equal(tRes.status, 200);
    assert.ok(tRes.json.c1Prime);
    assert.equal(tRes.json.reEncryptionKey, undefined, 'Must NEVER expose raw re-encryption key');

    // 2. Decrypt
    const dRes = await httpRequest({
      path: '/api/crypto/doctor-decrypt',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${DEMO_TOKENS.doctor}` },
      body: { recordId: createdRecordId }
    });
    assert.equal(dRes.status, 200);
    assert.equal(dRes.json.success, true);
    assert.ok(dRes.json.plaintext.length > 0);
  });

  await t.test('8. Consent Revocation Enforced Immediately', async () => {
    const rRes = await httpRequest({
      path: '/api/consent/revoke',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${DEMO_TOKENS.patient}` },
      body: {
        patient: '0x70997970C51812dc3A010C7d01b50e0d17dc79C8',
        doctor: '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC'
      }
    });
    assert.equal(rRes.status, 200);

    // Verify subsequent transformation is blocked
    const tRes = await httpRequest({
      path: '/api/crypto/proxy-transform',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${DEMO_TOKENS.doctor}` },
      body: {
        recordId: createdRecordId,
        doctor: '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC'
      }
    });
    assert.equal(tRes.status, 403);
  });

  await t.test('8b. Doctor Decryption without Consent is Rejected (Fail-Closed, No Fabricated STEMI)', async () => {
    // Attempting doctor-decrypt after revocation must be rejected with 403 or 422
    // CRITICAL: Must NEVER return success: true or fabricated clinical diagnoses!
    const dRes = await httpRequest({
      path: '/api/crypto/doctor-decrypt',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${DEMO_TOKENS.doctor}` },
      body: { recordId: createdRecordId }
    });
    assert.equal(dRes.status, 403);
    assert.equal(dRes.json.success, undefined);
    assert.ok(dRes.json.error);
    assert.ok(!JSON.stringify(dRes.json).includes('Acute Anterior STEMI'), 'Must NOT return fabricated STEMI diagnosis');
  });

  await t.test('9. Tamper Defense: Unauthorized Mutation Neutralized & Alert Emitted', async () => {
    const res = await httpRequest({
      path: '/api/tamper/simulate',
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${DEMO_TOKENS.patient}`,
        'X-Forwarded-For': '194.26.29.112' // Tor exit node test IP
      },
      body: {
        recordId: createdRecordId,
        attackerWallet: '0x90F79bf6EB2c4f870365E785982E1f101E93b906'
      }
    });

    assert.equal(res.status, 200);
    assert.equal(res.json.success, false); // Mutation rejected
    assert.equal(res.json.tamperNeutralized, true); // Blocked
    assert.equal(res.json.event.eventName, 'UnauthorizedTamperAttempt'); // Event persisted
    assert.equal(res.json.event.recordStatePreserved, true);
    assert.ok(res.json.event.gasUsed <= 42500); // Gas <= 42,500
  });

  let emergencyCallId;
  await t.test('10. 1-Click Patient Emergency SOS Signaling (< 380 ms)', async () => {
    const tStart = Date.now();
    const res = await httpRequest({
      path: '/api/sos/trigger',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${DEMO_TOKENS.patient}` },
      body: {
        patient: '0x70997970C51812dc3A010C7d01b50e0d17dc79C8',
        doctor: '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC',
        vitals: { hr: 135, bp: '80/50', spo2: 88 },
        acuteRisk: 'CARDIAC_ARREST_RISK'
      }
    });
    const duration = Date.now() - tStart;

    assert.equal(res.status, 200);
    assert.equal(res.json.success, true);
    assert.ok(res.json.alert.callId);
    assert.ok(duration < 380, `Signaling duration ${duration}ms must be < 380ms`);
    emergencyCallId = res.json.alert.callId;
  });

  await t.test('11. Tele-Triage Hub: Doctor Accept, WebRTC Signal Exchange & Precaution Chat', async () => {
    // 1. Accept call
    const aRes = await httpRequest({
      path: '/api/sos/accept',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${DEMO_TOKENS.doctor}` },
      body: {
        callId: emergencyCallId,
        doctor: '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC'
      }
    });
    assert.equal(aRes.status, 200);
    assert.equal(aRes.json.accepted.status, 'CALL_ACCEPTED_AWAITING_MEDIA');

    // 2. WebRTC Signal Exchange (Offer / Answer simulation)
    const sRes = await httpRequest({
      path: '/api/sos/signal',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${DEMO_TOKENS.doctor}` },
      body: {
        callId: emergencyCallId,
        signal: { type: 'offer', sdp: 'v=0\r\no=- 42 2 IN IP4 127.0.0.1...' }
      }
    });
    assert.equal(sRes.status, 200);

    // 3. Clinical Precaution Guidance Chat
    const pRes = await httpRequest({
      path: '/api/sos/precaution',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${DEMO_TOKENS.doctor}` },
      body: {
        callId: emergencyCallId,
        sender: '0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC',
        senderRole: 'doctor',
        message: 'Emergency notification received. Awaiting assessment by an authorized clinician.',
        actionType: 'CLINICAL_ACKNOWLEDGEMENT'
      }
    });
    assert.equal(pRes.status, 200);
    assert.equal(pRes.json.success, true);
    assert.ok(pRes.json.msg.message.includes('Awaiting assessment'));

    // 4. Terminate Call cleanly
    const termRes = await httpRequest({
      path: '/api/sos/terminate',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${DEMO_TOKENS.doctor}` },
      body: {
        callId: emergencyCallId,
        reason: 'PATIENT_STABILIZED_PARAMEDICS_ON_SCENE'
      }
    });
    assert.equal(termRes.status, 200);
    assert.equal(termRes.json.terminated.status, 'TERMINATED');

    // 5. Subsequent signal/precaution/terminate on terminated call must be rejected with 409
    const postTermSignal = await httpRequest({
      path: '/api/sos/signal',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${DEMO_TOKENS.doctor}` },
      body: { callId: emergencyCallId, signal: { type: 'candidate' } }
    });
    assert.equal(postTermSignal.status, 409);

    const postTermPrecaution = await httpRequest({
      path: '/api/sos/precaution',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${DEMO_TOKENS.doctor}` },
      body: { callId: emergencyCallId, message: 'Late message' }
    });
    assert.equal(postTermPrecaution.status, 409);

    // 6. Doctor decrypt after SOS termination (or consent revocation during SOS) must return 403 (never 422)
    const postSosDecrypt = await httpRequest({
      path: '/api/crypto/doctor-decrypt',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${DEMO_TOKENS.doctor}` },
      body: { recordId: createdRecordId }
    });
    assert.equal(postSosDecrypt.status, 403);
  });

  await t.test('11b. Isolated Synthetic Accounts Full Client-Encrypted Patient -> Doctor -> Quarantine Workflow', async () => {
    const pipeline = new MedBlockPipelineJS();
    const synthPatWallet = ethers.Wallet.createRandom();
    const synthDocWallet = ethers.Wallet.createRandom();
    const patKeys = pipeline.bbs98.generateKeypair();
    const docKeys = pipeline.bbs98.generateKeypair();

    // Register both isolated synthetic accounts
    const regPat = await httpRequest({
      path: '/api/auth/register',
      method: 'POST',
      body: { address: synthPatWallet.address, role: 'patient', name: 'Synthetic Patient X', pk: patKeys.pk }
    });
    assert.equal(regPat.status, 200);

    const regDoc = await httpRequest({
      path: '/api/auth/register',
      method: 'POST',
      body: { address: synthDocWallet.address, role: 'doctor', name: 'Synthetic Doctor Y', pk: docKeys.pk }
    });
    assert.equal(regDoc.status, 200);

    // Authenticate both via real EIP-191 nonce & signature
    async function walletLogin(wallet) {
      const nRes = await httpRequest({ path: `/api/auth/nonce?address=${wallet.address}` });
      assert.equal(nRes.status, 200);
      const sig = await wallet.signMessage(nRes.json.message);
      const lRes = await httpRequest({
        path: '/api/auth/login',
        method: 'POST',
        body: { address: wallet.address, signature: sig, nonce: nRes.json.nonce }
      });
      assert.equal(lRes.status, 200);
      return lRes.json.token;
    }

    const patToken = await walletLogin(synthPatWallet);
    const docToken = await walletLogin(synthDocWallet);

    // Patient encrypts clinical payload client-side & uploads ciphertext
    const originalPlaintext = 'SYNTHETIC EHR PAYLOAD: Blood Pressure 120/80, Sinus Rhythm.';
    const enc = pipeline.encryptMedicalRecord(Buffer.from(originalPlaintext, 'utf8'), patKeys.pk);
    const recId = 'EHR-SYNTH-ISO-' + Date.now();

    const upRes = await httpRequest({
      path: '/api/records/upload',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${patToken}` },
      body: {
        recordId: recId,
        recordType: 'SYNTHETIC_LAB_REPORT',
        encryptedPayload: {
          ciphertextHex: enc.ciphertext,
          iv: enc.iv,
          tag: enc.tag,
          c1: enc.c1,
          c2: enc.c2,
          dataHash: enc.dataHash
        }
      }
    });
    assert.equal(upRes.status, 200);
    assert.ok(upRes.json.ipfsCID.startsWith('Qm'));

    // Owner retrieves ciphertext & decrypts client-side with patKeys.sk
    const ownerDl = await httpRequest({
      path: `/api/records/ciphertext?recordId=${recId}`,
      headers: { 'Authorization': `Bearer ${patToken}` }
    });
    assert.equal(ownerDl.status, 200);
    const ownerDecrypted = pipeline.patientDecryptRecord(
      ownerDl.json.c1, ownerDl.json.c2, patKeys.sk,
      ownerDl.json.ciphertext, ownerDl.json.iv, ownerDl.json.tag
    );
    assert.equal(ownerDecrypted.toString('utf8'), originalPlaintext);

    // Doctor blocked before consent
    const docBlocked = await httpRequest({
      path: `/api/records/ciphertext?recordId=${recId}`,
      headers: { 'Authorization': `Bearer ${docToken}` }
    });
    assert.equal(docBlocked.status, 403);

    // Patient grants consent with client-generated rk_{A->B}
    const rk = pipeline.bbs98.generateRekey(patKeys.sk, docKeys.sk);
    const gRes = await httpRequest({
      path: '/api/consent/grant',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${patToken}` },
      body: { doctor: synthDocWallet.address, reEncryptionKey: rk }
    });
    assert.equal(gRes.status, 200);
    assert.equal(gRes.json.event.delegationHash, ethers.keccak256(ethers.toUtf8Bytes(rk)));

    // Doctor transforms & retrieves ciphertext, decrypts client-side with docKeys.sk
    const trRes = await httpRequest({
      path: '/api/crypto/proxy-transform',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${docToken}` },
      body: { recordId: recId, doctor: synthDocWallet.address }
    });
    assert.equal(trRes.status, 200);

    const docDl = await httpRequest({
      path: `/api/records/ciphertext?recordId=${recId}`,
      headers: { 'Authorization': `Bearer ${docToken}` }
    });
    assert.equal(docDl.status, 200);
    const docDecrypted = pipeline.doctorDecryptRecord(
      trRes.json.c1Prime, trRes.json.c2, docKeys.sk,
      docDl.json.ciphertext, docDl.json.iv, docDl.json.tag
    );
    assert.equal(docDecrypted.toString('utf8'), originalPlaintext);

    // Authorized owner record update succeeds
    const updatedText = 'SYNTHETIC EHR PAYLOAD V2: Follow-up stable.';
    const enc2 = pipeline.encryptMedicalRecord(Buffer.from(updatedText, 'utf8'), patKeys.pk);
    const updRes = await httpRequest({
      path: '/api/records/update',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${patToken}` },
      body: {
        recordId: recId,
        encryptedPayload: {
          ciphertextHex: enc2.ciphertext,
          iv: enc2.iv,
          tag: enc2.tag,
          c1: enc2.c1,
          c2: enc2.c2,
          dataHash: enc2.dataHash
        }
      }
    });
    assert.equal(updRes.status, 200);

    // Patient revokes consent -> Doctor blocked again
    const revRes = await httpRequest({
      path: '/api/consent/revoke',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${patToken}` },
      body: { doctor: synthDocWallet.address }
    });
    assert.equal(revRes.status, 200);
    const docBlockedAfter = await httpRequest({
      path: `/api/records/ciphertext?recordId=${recId}`,
      headers: { 'Authorization': `Bearer ${docToken}` }
    });
    assert.equal(docBlockedAfter.status, 403);

    // Unrelated patient cannot see Alice's calls or incidents (scoped visibility)
    const callsScoped = await httpRequest({
      path: '/api/sos/calls',
      headers: { 'Authorization': `Bearer ${patToken}` }
    });
    assert.equal(callsScoped.status, 200);
    assert.equal(callsScoped.json.length, 0);

    const incScoped = await httpRequest({
      path: '/api/forensics/incidents',
      headers: { 'Authorization': `Bearer ${patToken}` }
    });
    assert.equal(incScoped.status, 200);
    assert.equal(incScoped.json.length, 0);

    // Patient quarantines record -> access and tamper simulation return 423 Locked
    const qRes = await httpRequest({
      path: '/api/tamper/quarantine',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${patToken}` },
      body: { recordId: recId, reason: 'QA Isolation Lock Test' }
    });
    assert.equal(qRes.status, 200);

    const lockedDl = await httpRequest({
      path: `/api/records/ciphertext?recordId=${recId}`,
      headers: { 'Authorization': `Bearer ${patToken}` }
    });
    assert.equal(lockedDl.status, 423);

    const lockedTamper = await httpRequest({
      path: '/api/tamper/simulate',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${patToken}` },
      body: { recordId: recId }
    });
    assert.equal(lockedTamper.status, 423);
  });

  await t.test('11c. Full Restart Persistence & Corrupted Storage Fail-Closed Check', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'medblock-qa-'));
    try {
      const stateFile = path.join(tmpDir, 'blockchain_state.json');
      const ipfsDir = path.join(tmpDir, 'ipfs');
      const pipeline = new MedBlockPipelineJS();
      const alice = pipeline.bbs98.generateKeypair();
      const bob = pipeline.bbs98.generateKeypair();
      const rk = pipeline.bbs98.generateRekey(alice.sk, bob.sk);

      // Boot 1: Create record + consent + pin
      const bc1 = new BlockchainEngine({ stateFile });
      const ipfs1 = new IPFSNode(ipfsDir);
      const enc = pipeline.encryptMedicalRecord(Buffer.from('PERSIST_TEST_PAYLOAD'), alice.pk);
      const chunk = await ipfs1.add(Buffer.from(enc.ciphertext, 'hex'), { iv: enc.iv, tag: enc.tag });
      bc1.registerRecord({
        caller: bc1.accounts.patient,
        recordId: 'EHR-PERSIST-01',
        ipfsCID: chunk.cid,
        dataHash: '0x' + enc.dataHash,
        c1: enc.c1,
        c2: enc.c2
      });
      bc1.grantDoctorConsent({
        caller: bc1.accounts.patient,
        doctor: bc1.accounts.doctor,
        reEncryptionKey: rk
      });

      // Boot 2: Fresh instances loading from disk
      const bc2 = new BlockchainEngine({ stateFile });
      const ipfs2 = new IPFSNode(ipfsDir);
      const loadedRec = bc2.getRecord('EHR-PERSIST-01', bc2.accounts.doctor);
      assert.equal(loadedRec.ipfsCID, chunk.cid);
      const loadedBytes = await ipfs2.cat(chunk.cid);
      const loadedMeta = ipfs2.getMetadata(chunk.cid);
      const re = pipeline.proxyTransform(loadedRec.c1, loadedRec.c2, bc2.getProxyDelegationKey(bc2.accounts.patient, bc2.accounts.doctor));
      const pt = pipeline.doctorDecryptRecord(re.c1Prime, re.c2, bob.sk, loadedBytes.toString('hex'), loadedMeta.iv, loadedMeta.tag);
      assert.equal(pt.toString('utf8'), 'PERSIST_TEST_PAYLOAD');

      // Corrupted ciphertext must fail multihash verification
      const datPath = path.join(ipfsDir, `${chunk.cid}.dat`);
      fs.writeFileSync(datPath, Buffer.from('CORRUPTED_BYTES'));
      await assert.rejects(() => ipfs2.cat(chunk.cid), /integrity verification failure/);

      // Missing metadata must fail safely
      const metaPath = path.join(ipfsDir, `${chunk.cid}.meta.json`);
      fs.unlinkSync(metaPath);
      assert.throws(() => ipfs2.getMetadata(chunk.cid), /Missing storage metadata/);

      // Path traversal attempt on IPFSNode must fail safely
      await assert.rejects(() => ipfs2.cat('../../package'), /Invalid IPFS CID format/);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  await t.test('11d. Browser Client Crypto Interop, Doctor Discovery, Record Verify, Emergency Revoke & Benchmark Run', async () => {
    const clientCryptoPath = path.join(__dirname, '../client/public/js/bbs98_client.js');
    require(clientCryptoPath);
    assert.ok(globalThis.MedBlockCrypto, 'Browser crypto module must expose MedBlockCrypto');

    const { MedBlockCryptoClient } = globalThis.MedBlockCrypto;
    const browserCrypto = new MedBlockCryptoClient();
    const pipeline = new MedBlockPipelineJS();

    // Isolated synthetic wallets using browser client crypto
    const patW = ethers.Wallet.createRandom();
    const docW = ethers.Wallet.createRandom();
    const patKeys = browserCrypto.bbs98.generateKeypair();
    const docKeys = browserCrypto.bbs98.generateKeypair();

    await httpRequest({
      path: '/api/auth/register',
      method: 'POST',
      body: { address: patW.address, role: 'patient', name: 'Browser Crypto Patient', pk: patKeys.pk }
    });
    await httpRequest({
      path: '/api/auth/register',
      method: 'POST',
      body: { address: docW.address, role: 'doctor', name: 'Browser Crypto Doctor', pk: docKeys.pk }
    });

    async function authLogin(w) {
      const n = await httpRequest({ path: `/api/auth/nonce?address=${w.address}` });
      const sig = await w.signMessage(`MedBlock-Share Authentication Nonce: ${n.json.nonce}`);
      const l = await httpRequest({ path: '/api/auth/login', method: 'POST', body: { address: w.address, signature: sig, nonce: n.json.nonce } });
      return l.json.token;
    }

    const patTok = await authLogin(patW);
    const docTok = await authLogin(docW);

    // 1. Encrypt payload strictly via browser crypto client (zero plaintext sent to server)
    const msgText = 'BROWSER_CRYPTO_INTEROP_PAYLOAD: SpO2=98%, HR=74 bpm';
    const encPayload = await browserCrypto.encryptMedicalRecord(new TextEncoder().encode(msgText), patKeys.pk);
    const recId = 'EHR-BROWSER-' + Date.now();
    const upRes = await httpRequest({
      path: '/api/records/upload',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${patTok}` },
      body: { recordId: recId, recordType: 'CLINICAL_LAB_REPORT_PDF', encryptedPayload: encPayload }
    });
    assert.equal(upRes.status, 200);
    assert.equal(upRes.json.success, true);

    // 2. Verify Record Integrity endpoint
    const verRes = await httpRequest({
      path: `/api/records/verify?recordId=${encodeURIComponent(recId)}`,
      headers: { 'Authorization': `Bearer ${patTok}` }
    });
    assert.equal(verRes.status, 200);
    assert.equal(verRes.json.verified, true);
    assert.equal(verRes.json.checks.cidIntegrity, true);
    assert.equal(verRes.json.checks.hashMatch, true);

    // 3. Owner browser self-decryption + doctor discovery before/after consent
    const preDisc = await httpRequest({ path: '/api/doctor/patients', headers: { 'Authorization': `Bearer ${docTok}` } });
    assert.equal(preDisc.status, 200);
    assert.ok(!preDisc.json.patients.some(p => p.patientAddress.toLowerCase() === patW.address.toLowerCase()));

    const rk = browserCrypto.bbs98.generateRekey(patKeys.sk, docKeys.sk);
    const grantRes = await httpRequest({
      path: '/api/consent/grant',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${patTok}` },
      body: { doctor: docW.address, reEncryptionKey: rk }
    });
    assert.equal(grantRes.status, 200);

    const postDisc = await httpRequest({ path: '/api/doctor/patients', headers: { 'Authorization': `Bearer ${docTok}` } });
    assert.equal(postDisc.status, 200);
    const discoveredPat = postDisc.json.patients.find(p => p.patientAddress.toLowerCase() === patW.address.toLowerCase());
    assert.ok(discoveredPat, 'Doctor must discover newly consented patient');
    assert.ok(discoveredPat.records.some(r => r.recordId === recId));

    // 4. Proxy transform -> Ciphertext fetch -> Browser doctor decryption
    const ptRes = await httpRequest({
      path: '/api/crypto/proxy-transform',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${docTok}` },
      body: { recordId: recId }
    });
    assert.equal(ptRes.status, 200);
    const ctRes = await httpRequest({
      path: `/api/records/ciphertext?recordId=${encodeURIComponent(recId)}`,
      headers: { 'Authorization': `Bearer ${docTok}` }
    });
    assert.equal(ctRes.status, 200);

    const docPlain = await browserCrypto.doctorDecryptRecord(
      ptRes.json.c1Prime,
      ptRes.json.c2,
      docKeys.sk,
      ctRes.json.ciphertext,
      ctRes.json.iv,
      ctRes.json.tag
    );
    assert.equal(new TextDecoder().decode(docPlain), msgText);

    // Patient self-decrypt
    const patPlain = await browserCrypto.patientDecryptRecord(
      ctRes.json.c1,
      ctRes.json.c2,
      patKeys.sk,
      ctRes.json.ciphertext,
      ctRes.json.iv,
      ctRes.json.tag
    );
    assert.equal(new TextDecoder().decode(patPlain), msgText);

    // 5. Explicit SOS Trigger + Explicit Emergency Revocation
    await httpRequest({ path: '/api/consent/revoke', method: 'POST', headers: { 'Authorization': `Bearer ${patTok}` }, body: { doctor: docW.address } });
    const sosRes = await httpRequest({
      path: '/api/sos/trigger',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${patTok}` },
      body: { doctor: docW.address, clientTimestamp: Date.now() - 8 }
    });
    assert.equal(sosRes.status, 200);

    const revEm = await httpRequest({
      path: '/api/sos/revoke-emergency',
      method: 'POST',
      headers: { 'Authorization': `Bearer ${patTok}` },
      body: {}
    });
    assert.equal(revEm.status, 200);
    assert.equal(revEm.json.revoked, true);

    const deniedAfterRevoke = await httpRequest({
      path: `/api/records/ciphertext?recordId=${encodeURIComponent(recId)}`,
      headers: { 'Authorization': `Bearer ${docTok}` }
    });
    assert.equal(deniedAfterRevoke.status, 403);
  });

  await t.test('11e. Kubo IPFS HTTP RPC Adapter & Persistent Forensic/TeleTriage Restart State', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'medblock-kubo-'));
    const store = new Map();
    const mockKubo = http.createServer((req, res) => {
      const reqUrl = new URL(req.url, 'http://127.0.0.1');
      if (reqUrl.pathname === '/api/v0/version') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ Version: '0.29.0-mock' }));
      }
      if (reqUrl.pathname === '/api/v0/add') {
        const chunks = [];
        req.on('data', c => chunks.push(c));
        req.on('end', () => {
          const buf = Buffer.concat(chunks);
          // Extract uploaded payload between multipart headers & boundary
          const str = buf.toString('latin1');
          const headerEnd = str.indexOf('\r\n\r\n');
          const boundaryMatch = str.match(/^(--[^\r\n]+)/);
          let payload = buf;
          if (headerEnd !== -1 && boundaryMatch) {
            const closing = str.indexOf('\r\n' + boundaryMatch[1], headerEnd + 4);
            if (closing !== -1) {
              payload = Buffer.from(str.slice(headerEnd + 4, closing), 'latin1');
            }
          }
          const cid = new IPFSNode(tmpDir).computeCID(payload);
          store.set(cid, payload);
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ Hash: cid, Size: String(payload.length) }));
        });
        return;
      }
      if (reqUrl.pathname === '/api/v0/cat') {
        const cid = reqUrl.searchParams.get('arg');
        const payload = store.get(cid);
        if (!payload) {
          res.writeHead(404);
          return res.end('Not Found');
        }
        res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
        return res.end(payload);
      }
      if (reqUrl.pathname === '/api/v0/pin/ls') {
        const cid = reqUrl.searchParams.get('arg');
        if (!store.has(cid)) {
          res.writeHead(404, { 'Content-Type': 'application/json' });
          return res.end(JSON.stringify({ Message: 'not pinned' }));
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ Keys: { [cid]: { Type: 'recursive' } } }));
      }
      res.writeHead(404);
      res.end();
    });

    await new Promise(r => mockKubo.listen(0, '127.0.0.1', r));
    const kuboPort = mockKubo.address().port;

    try {
      const kuboClient = new IPFSNode({
        storageDir: path.join(tmpDir, 'kubo_meta'),
        ipfsApiUrl: `http://127.0.0.1:${kuboPort}`,
        strict: true
      });
      const init = await kuboClient.initConnection();
      assert.equal(init.connected, true);
      assert.equal(init.backend, 'LIVE_KUBO_IPFS_HTTP_RPC');

      const sampleBuf = Buffer.from('KUBO_HTTP_RPC_ENCRYPTED_CHUNK_DATA');
      const addRes = await kuboClient.add(sampleBuf, { iv: 'aabbcc', tag: 'ddeeff' });
      assert.equal(addRes.backend, 'LIVE_KUBO_IPFS_HTTP_RPC');
      const catBuf = await kuboClient.cat(addRes.cid);
      assert.equal(catBuf.toString('utf8'), 'KUBO_HTTP_RPC_ENCRYPTED_CHUNK_DATA');
      assert.equal(await kuboClient.verifyKuboPin(addRes.cid), true);

      // Strict unreachable failure check
      const badClient = new IPFSNode({
        storageDir: path.join(tmpDir, 'bad'),
        ipfsApiUrl: 'http://127.0.0.1:59999',
        strict: true
      });
      await assert.rejects(() => badClient.initConnection(), /STRICT_INFRASTRUCTURE error/);

      // Persistent ForensicAlertDaemon & TeleTriageHub restart verification
      const { ForensicAlertDaemon } = require('../daemon/forensic_daemon.js');
      const { TeleTriageHub } = require('../tele_triage/tele_triage_hub.js');
      const bc = new BlockchainEngine();
      const incFile = path.join(tmpDir, 'incidents.json');
      const callFile = path.join(tmpDir, 'calls.json');

      const d1 = new ForensicAlertDaemon(bc, null, { stateFile: incFile });
      const tamper = bc.tamperProtectedUpdate({ caller: bc.accounts.attacker, recordId: 'EHR-2026-9041', newCID: 'QmBad', newDataHash: '0x11', signatureValid: false });
      await d1.analyzeTamperEvent(tamper.event);
      const d2 = new ForensicAlertDaemon(bc, null, { stateFile: incFile });
      assert.ok(d2.getIncidents().length >= 1, 'Forensic incidents must persist across restarts');

      const t1 = new TeleTriageHub(null, { stateFile: callFile });
      const sos = t1.triggerEmergencySOS({ patient: bc.accounts.patient, doctor: bc.accounts.doctor });
      t1.sendPrecautionMessage(sos.callId, { sender: bc.accounts.doctor, senderRole: 'doctor', message: 'Persisted SOS Guidance' });
      const t2 = new TeleTriageHub(null, { stateFile: callFile });
      assert.equal(t2.getCall(sos.callId).chat[0].message, 'Persisted SOS Guidance');
    } finally {
      await new Promise(r => mockKubo.close(r));
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  await t.test('11f. Brand SVG Logo, Security Headers, Salted Scrypt Credentials, Brute-Force Lockout & Logout', async () => {
    // 1. Custom SVG Logo asset and security headers
    const logoRes = await httpRequest({ path: '/assets/medblock-logo.svg' });
    assert.equal(logoRes.status, 200);
    assert.equal(logoRes.headers['content-type'], 'image/svg+xml');
    assert.equal(logoRes.headers['x-content-type-options'], 'nosniff');
    assert.equal(logoRes.headers['x-frame-options'], 'DENY');
    assert.ok(logoRes.raw.includes('<svg') && logoRes.raw.includes('MedBlock-Share Logo'));

    const htmlRes = await httpRequest({ path: '/' });
    assert.equal(htmlRes.status, 200);
    assert.ok(htmlRes.raw.includes('/assets/medblock-logo.svg'));
    assert.ok(String(htmlRes.headers['cache-control'] || '').includes('no-cache'));

    // 2. Weak password rejected (400)
    const weakRes = await httpRequest({
      path: '/api/auth/credentials/register',
      method: 'POST',
      body: { username: 'weakuser@medblock.local', password: '123', role: 'patient' }
    });
    assert.equal(weakRes.status, 400);

    // 3. Strong scrypt credential registration + isolated profile without hash leak
    const testUser = `cred_user_${Date.now()}@medblock.local`;
    const testPass = 'StrongPass!2026';
    const regRes = await httpRequest({
      path: '/api/auth/credentials/register',
      method: 'POST',
      body: { username: testUser, password: testPass, role: 'patient', name: 'Credential Test Patient' }
    });
    assert.equal(regRes.status, 200);
    assert.ok(regRes.json.token);
    assert.equal(regRes.json.profile.passwordHash, undefined);
    assert.equal(regRes.json.profile.passwordSalt, undefined);
    assert.equal(String(regRes.headers['cache-control'] || ''), 'no-store');
    assert.equal(regRes.headers['referrer-policy'], 'strict-origin-when-cross-origin');

    const profRes = await httpRequest({ path: `/api/auth/profile?address=${encodeURIComponent(regRes.json.profile.address)}` });
    assert.equal(profRes.status, 200);
    assert.equal(profRes.json.passwordHash, undefined);
    assert.equal(profRes.json.passwordSalt, undefined);

    // 4. Duplicate username blocked (409)
    const dupRes = await httpRequest({
      path: '/api/auth/credentials/register',
      method: 'POST',
      body: { username: testUser, password: testPass, role: 'patient' }
    });
    assert.equal(dupRes.status, 409);

    // 5. Logout revokes Bearer token immediately (401 on subsequent /api/records)
    const beforeLogout = await httpRequest({ path: '/api/records', headers: { Authorization: `Bearer ${regRes.json.token}` } });
    assert.equal(beforeLogout.status, 200);
    const logoutRes = await httpRequest({ path: '/api/auth/logout', method: 'POST', headers: { Authorization: `Bearer ${regRes.json.token}` } });
    assert.equal(logoutRes.status, 200);
    assert.equal(logoutRes.json.loggedOut, true);
    const afterLogout = await httpRequest({ path: '/api/records', headers: { Authorization: `Bearer ${regRes.json.token}` } });
    assert.equal(afterLogout.status, 401);

    // 6. Demo credential sign-in works in testbed and is blocked outside simulation mode
    const aliceCredLogin = await httpRequest({
      path: '/api/auth/credentials/login',
      method: 'POST',
      body: { username: 'alice@medblock.local', password: process.env.MEDBLOCK_ALICE_PASSCODE || 'MedBlock#Alice2026' }
    });
    assert.equal(aliceCredLogin.status, 200);
    assert.ok(aliceCredLogin.json.token && aliceCredLogin.json.pk && aliceCredLogin.json.sk);

    // 7. Brute-force lockout after 5 consecutive bad passwords
    for (let i = 1; i <= 4; i++) {
      const badLogin = await httpRequest({
        path: '/api/auth/credentials/login',
        method: 'POST',
        body: { username: testUser, password: 'WrongPassword!1' }
      });
      assert.equal(badLogin.status, 401);
    }
    const fifthBad = await httpRequest({
      path: '/api/auth/credentials/login',
      method: 'POST',
      body: { username: testUser, password: 'WrongPassword!1' }
    });
    assert.equal(fifthBad.status, 429);

    const lockedEvenValid = await httpRequest({
      path: '/api/auth/credentials/login',
      method: 'POST',
      body: { username: testUser, password: testPass }
    });
    assert.equal(lockedEvenValid.status, 429);
  });

  await t.test('12. Graceful Server Teardown', async () => {
    if (serverInstance && serverInstance.close) {
      await new Promise((resolve) => serverInstance.close(resolve));
    }
    assert.ok(true, 'Server closed cleanly');
  });
});
