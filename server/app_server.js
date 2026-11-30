/**
 * MedBlock-Share: Comprehensive Unified Backend Server
 * End-to-End Functional Architecture:
 *   - Decentralized IPFS Storage Node Adapter
 *   - Blockchain State & Tamper-Detection Engine (Solidity 0.8.24)
 *   - BBS98 Proxy Re-Encryption Engine (Blaze-Bleumer-Strauss 1998)
 *   - Automated Web3 Forensic Alert Daemon & GeoIP Resolver
 *   - Emergency Tele-Triage & WebRTC Signaling Hub
 *   - Real-Time Dual Push & Server-Sent Events (SSE) Broadcaster
 */

const http = require('http');
const fs = require('fs');
const path = require('path');
const url = require('url');
const crypto = require('crypto');
const { ethers } = require('ethers');

const { IPFSNode } = require('./ipfs_node');
const { BlockchainEngine } = require('./blockchain_engine');
const { ForensicAlertDaemon } = require('../daemon/forensic_daemon');
const { TeleTriageHub } = require('../tele_triage/tele_triage_hub');
const { BBS98EngineJS, MedBlockPipelineJS } = require('../crypto_pre/bbs98');

const PORT = process.env.PORT || 4000;

class PushRelay {
  constructor() {
    this.clients = new Set();
  }

  addClient(res) {
    this.clients.add(res);
  }

  removeClient(res) {
    this.clients.delete(res);
  }

  broadcast(eventType, data) {
    const payload = `event: ${eventType}\ndata: ${JSON.stringify(data)}\n\n`;
    for (const client of this.clients) {
      try {
        client.write(payload);
      } catch (err) {
        this.clients.delete(client);
      }
    }
  }
}

const pushRelay = new PushRelay();
const ipfs = new IPFSNode(path.join(__dirname, '../data/ipfs_chunks'));
const blockchain = new BlockchainEngine();
const daemon = new ForensicAlertDaemon(blockchain, pushRelay);
const teleTriage = new TeleTriageHub(pushRelay);
const prePipeline = new MedBlockPipelineJS();

// Demo Patient Alice & Doctor Bob Keypairs
const aliceKeys = prePipeline.bbs98.generateKeypair();
const bobKeys = prePipeline.bbs98.generateKeypair();
const demoRekey = prePipeline.bbs98.generateRekey(aliceKeys.sk, bobKeys.sk);

// Initialize demo re-encryption delegation in proxy key store (Local Simulation Testbed only)
blockchain.delegationKeyStore.set(
  `${blockchain.accounts.patient.toLowerCase()}:${blockchain.accounts.doctor.toLowerCase()}`,
  demoRekey
);

// Pre-seed demo active emergency call for testing / dashboard demo in simulation testbed
teleTriage.activeCalls.set("CALL-9014", {
  callId: "CALL-9014",
  patient: blockchain.accounts.patient,
  doctor: blockchain.accounts.doctor,
  connectedDoctor: blockchain.accounts.doctor,
  status: "CALL_ACCEPTED_AWAITING_MEDIA",
  connectionState: "negotiating",
  patientCandidates: [],
  doctorCandidates: [],
  sdpOffer: null,
  sdpAnswer: null,
  chat: []
});

// Cryptographic Authentication, Nonce & Session Token State
const activeNonces = new Map(); // address => { nonce, createdAt }
const activeSessions = new Map(); // token => { address, role, expiresAt }
const ipRateLimits = new Map(); // ip => { count, resetAt }

// Pre-seeded local test/demo session tokens
const DEMO_TOKENS = {
  patient: "demo-token-patient-alice-90214",
  doctor: "demo-token-doctor-bob-cardiology-771"
};
activeSessions.set(DEMO_TOKENS.patient, {
  address: blockchain.accounts.patient.toLowerCase(),
  role: "patient",
  expiresAt: Date.now() + 86400000 * 365
});
activeSessions.set(DEMO_TOKENS.doctor, {
  address: blockchain.accounts.doctor.toLowerCase(),
  role: "doctor",
  expiresAt: Date.now() + 86400000 * 365
});

// In-memory User Authentication & Profile Registry
const userProfiles = new Map();
userProfiles.set(blockchain.accounts.patient.toLowerCase(), {
  address: blockchain.accounts.patient,
  role: "patient",
  name: "Jane Alice Doe",
  pk: aliceKeys.pk,
  dob: "1988-04-12",
  registeredAt: Date.now() - 86400000
});
userProfiles.set(blockchain.accounts.doctor.toLowerCase(), {
  address: blockchain.accounts.doctor,
  role: "doctor",
  name: "Dr. Robert Smith (Cardiology Lead)",
  pk: bobKeys.pk,
  specialty: "Interventional Cardiology",
  registeredAt: Date.now() - 86400000
});

const TRUSTED_PROXIES = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1']);

function extractClientIP(req) {
  const remote = req.socket.remoteAddress || '127.0.0.1';
  if (TRUSTED_PROXIES.has(remote)) {
    const forwarded = req.headers['x-forwarded-for'];
    if (forwarded) {
      return forwarded.split(',')[0].trim();
    }
    if (req.headers['x-real-ip']) {
      return req.headers['x-real-ip'];
    }
  }
  return remote;
}

function getCORSOrigin(req) {
  const origin = req.headers['origin'];
  const ALLOWED = [
    'http://localhost:3000',
    'http://127.0.0.1:4000',
    'http://localhost:4000',
    'http://127.0.0.1:3000'
  ];
  if (origin && (ALLOWED.includes(origin) || origin.startsWith('http://127.0.0.1:') || origin.startsWith('http://localhost:'))) {
    return origin;
  }
  return 'http://127.0.0.1:4000';
}

function checkRateLimit(ip, limit = 100, windowMs = 60000) {
  const now = Date.now();
  let record = ipRateLimits.get(ip);
  if (!record || record.resetAt < now) {
    record = { count: 1, resetAt: now + windowMs };
    ipRateLimits.set(ip, record);
    return true;
  }
  record.count++;
  return record.count <= limit;
}

function requireAuthentication(req, parsedUrl) {
  const authHeader = req.headers['authorization'];
  let token = null;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    token = authHeader.slice(7).trim();
  } else if (parsedUrl && parsedUrl.query && parsedUrl.query.token) {
    token = parsedUrl.query.token;
  }

  if (!token) {
    return {
      session: null,
      statusCode: 401,
      error: "Authentication required: missing Bearer token in Authorization header or query parameter"
    };
  }

  if (!activeSessions.has(token)) {
    return {
      session: null,
      statusCode: 401,
      error: "Authentication failed: invalid or unknown session token"
    };
  }

  const session = activeSessions.get(token);
  if (session.expiresAt <= Date.now()) {
    activeSessions.delete(token);
    return {
      session: null,
      statusCode: 401,
      error: "Authentication failed: session token has expired"
    };
  }

  return { session, statusCode: 200, error: null };
}

function sendJSON(res, statusCode, data, req = null) {
  const origin = req ? getCORSOrigin(req) : 'http://127.0.0.1:4000';
  res.writeHead(statusCode, {
    'Content-Type': 'application/json',
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Forwarded-For, X-Real-IP'
  });
  res.end(JSON.stringify(data));
}

function parseBody(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', chunk => body += chunk);
    req.on('end', () => {
      try {
        resolve(body ? JSON.parse(body) : {});
      } catch (e) {
        resolve(body);
      }
    });
    req.on('error', reject);
  });
}

const server = http.createServer(async (req, res) => {
  const parsedUrl = url.parse(req.url, true);
  const pathname = parsedUrl.pathname;
  const method = req.method;
  const clientIP = extractClientIP(req);

  // Rate limiting check for sensitive endpoints
  if (!checkRateLimit(clientIP, 300, 60000)) {
    return sendJSON(res, 429, { error: "Too many requests. Rate limit exceeded." }, req);
  }

  // CORS Preflight
  if (method === 'OPTIONS') {
    const origin = getCORSOrigin(req);
    res.writeHead(204, {
      'Access-Control-Allow-Origin': origin,
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Forwarded-For, X-Real-IP'
    });
    return res.end();
  }

  // Real-time Push Notification SSE Stream
  if (pathname === '/api/events') {
    const origin = getCORSOrigin(req);
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache',
      'Connection': 'keep-alive',
      'Access-Control-Allow-Origin': origin
    });
    res.write('event: connected\ndata: {"status":"connected"}\n\n');
    pushRelay.addClient(res);
    req.on('close', () => pushRelay.removeClient(res));
    return;
  }

  // --- API ENDPOINTS ---

  // 1. Health & Architecture Diagnostics
  if (pathname === '/api/health' && method === 'GET') {
    return sendJSON(res, 200, {
      status: "ONLINE",
      version: "MedBlock-Share v2.2.0 (Academic Research Prototype)",
      smartContract: "MedBlockRegistry.sol (Solidity 0.8.24)",
      preEngine: "BBS98 (Blaze-Bleumer-Strauss 1998 Atomic PRE)",
      ipfsStatus: "Deterministic CIDv0 Multihash Chunk Store (Persistent Disk Metadata)",
      executionMode: blockchain.executionMode,
      network: blockchain.isContractConnected
        ? `EVM Contract Connected (${blockchain.rpcUrl})`
        : "Local Simulation Testbed (EVM-compatible demonstration mode)",
      blockNumber: blockchain.blockNumber,
      demoAccounts: {
        patientAlice: {
          address: blockchain.accounts.patient,
          pk: aliceKeys.pk,
          name: "Jane Alice Doe"
        },
        doctorBob: {
          address: blockchain.accounts.doctor,
          pk: bobKeys.pk,
          name: "Dr. Robert Smith (Cardiology)"
        },
        attackerEve: {
          address: blockchain.accounts.attacker,
          proxyIP: "194.26.29.112:8080 (Tor-Exit-Node)"
        }
      }
    }, req);
  }

  // 1b. Cryptographic Challenge Nonce Generation
  if (pathname === '/api/auth/nonce' && method === 'GET') {
    const address = (parsedUrl.query.address || '').toLowerCase();
    if (!address || !ethers.isAddress(address)) {
      return sendJSON(res, 400, { error: "Valid Ethereum address parameter required" }, req);
    }
    const nonce = crypto.randomBytes(32).toString('hex');
    activeNonces.set(address, { nonce, createdAt: Date.now() });
    return sendJSON(res, 200, {
      success: true,
      address,
      nonce,
      message: `MedBlock-Share Authentication Nonce: ${nonce}`
    }, req);
  }

  // 1c. Wallet-Based Cryptographic Signature Authentication & Session Login
  if (pathname === '/api/auth/login' && method === 'POST') {
    const body = await parseBody(req);
    const { address, signature, nonce } = body;
    if (!address || !signature || !nonce) {
      return sendJSON(res, 400, { error: "Address, signature, and nonce are required" }, req);
    }
    const cleanAddr = address.toLowerCase();
    const stored = activeNonces.get(cleanAddr);
    if (!stored || stored.nonce !== nonce) {
      return sendJSON(res, 401, { error: "Invalid or expired authentication nonce" }, req);
    }
    if (Date.now() - stored.createdAt > 300000) { // 5-minute nonce expiry
      activeNonces.delete(cleanAddr);
      return sendJSON(res, 401, { error: "Authentication nonce expired" }, req);
    }
    // Single-use validation: delete nonce immediately to prevent replay attacks
    activeNonces.delete(cleanAddr);

    let recovered;
    try {
      recovered = ethers.verifyMessage(`MedBlock-Share Authentication Nonce: ${nonce}`, signature);
    } catch (e) {
      return sendJSON(res, 401, { error: "Cryptographic signature verification failed: " + e.message }, req);
    }

    if (recovered.toLowerCase() !== cleanAddr) {
      return sendJSON(res, 401, { error: `Signer mismatch: expected ${cleanAddr} but got ${recovered.toLowerCase()}` }, req);
    }

    const profile = userProfiles.get(cleanAddr) || {
      address: ethers.getAddress(cleanAddr),
      role: cleanAddr === blockchain.accounts.doctor.toLowerCase() ? "doctor" : "patient"
    };

    const sessionToken = crypto.randomBytes(32).toString('hex');
    activeSessions.set(sessionToken, {
      address: cleanAddr,
      role: profile.role,
      expiresAt: Date.now() + 7200000 // 2-hour session duration
    });

    return sendJSON(res, 200, {
      success: true,
      token: sessionToken,
      profile
    }, req);
  }

  // 2. User Authentication & Registration
  if (pathname === '/api/auth/register' && method === 'POST') {
    const body = await parseBody(req);
    const { address, role, name, pk } = body;
    if (!address || !role) {
      return sendJSON(res, 400, { error: "Address and role are required" }, req);
    }

    const profile = {
      address,
      role: role.toLowerCase(),
      name: name || (role === "doctor" ? "Dr. Specialist" : "Patient User"),
      pk: pk || (role === "doctor" ? bobKeys.pk : aliceKeys.pk),
      registeredAt: Date.now()
    };

    userProfiles.set(address.toLowerCase(), profile);
    return sendJSON(res, 200, { success: true, profile }, req);
  }

  if (pathname === '/api/auth/profile' && method === 'GET') {
    const address = parsedUrl.query.address || blockchain.accounts.patient;
    const profile = userProfiles.get(address.toLowerCase());
    if (profile) return sendJSON(res, 200, profile, req);
    return sendJSON(res, 404, { error: "User profile not found" }, req);
  }

  // 3. Benchmark Results
  if (pathname === '/api/benchmark' && method === 'GET') {
    const resultsPath = path.join(__dirname, '../benchmark/mimic3_results.json');
    if (fs.existsSync(resultsPath)) {
      const data = JSON.parse(fs.readFileSync(resultsPath, 'utf8'));
      return sendJSON(res, 200, data, req);
    }
    return sendJSON(res, 404, { error: "Benchmark data not generated yet" }, req);
  }

  // 4. Retrieve Patient Records (Protected)
  if (pathname === '/api/records' && method === 'GET') {
    const auth = requireAuthentication(req, parsedUrl);
    if (auth.error) {
      return sendJSON(res, auth.statusCode, { error: auth.error }, req);
    }
    const session = auth.session;
    const requestedPatient = (parsedUrl.query.patient || session.address).toLowerCase();

    // Enforce authorization independently of request-body/query fields
    if (session.address !== requestedPatient) {
      const isDoctor = session.role === 'doctor' || session.address === blockchain.accounts.doctor.toLowerCase();
      const consent = blockchain.getDoctorConsent(requestedPatient, session.address);
      const em = blockchain.activeEmergencyAccess ? blockchain.activeEmergencyAccess.get(requestedPatient) : null;
      const now = Math.floor(Date.now() / 1000);
      const hasEmergency = em && em.active && em.authorizedDoctor.toLowerCase() === session.address && em.expiry > now;

      if (!isDoctor || (!consent.isAuthorized && !hasEmergency)) {
        return sendJSON(res, 403, { error: "Forbidden: caller lacks authorization to access patient records" }, req);
      }
    }

    const ids = blockchain.getPatientRecordIds(requestedPatient);
    const recordsList = [];
    for (const id of ids) {
      try {
        const r = blockchain.records.get(id);
        if (r) recordsList.push(r);
      } catch (e) {}
    }
    return sendJSON(res, 200, recordsList, req);
  }

  // 5. Upload & Encrypt Medical Record (AES-256-GCM + BBS98) (Protected)
  if (pathname === '/api/records/upload' && method === 'POST') {
    const auth = requireAuthentication(req, parsedUrl);
    if (auth.error) {
      return sendJSON(res, auth.statusCode, { error: auth.error }, req);
    }
    const session = auth.session;

    const body = await parseBody(req);
    const { recordId, patient, recordType, content, fileBase64 } = body;

    // Enforce patient ownership independently of request-body fields:
    if (patient && patient.toLowerCase() !== session.address) {
      return sendJSON(res, 403, { error: "Forbidden: cannot register records for a different patient address" }, req);
    }
    const recordOwner = session.address;

    const dataBuffer = fileBase64
      ? Buffer.from(fileBase64, 'base64')
      : Buffer.from(content || "CONFIDENTIAL EHR TELEMETRY RECORD");

    // Client-side AES-256-GCM + BBS98 Encryption under Patient PK
    const profile = userProfiles.get(recordOwner) || {};
    const pk = profile.pk || aliceKeys.pk;
    const encrypted = prePipeline.encryptMedicalRecord(dataBuffer, pk);

    // Add Encrypted Chunks to IPFS (with persistent on-disk metadata)
    const ipfsRecord = await ipfs.add(Buffer.from(encrypted.ciphertext, 'hex'), {
      recordId,
      recordType,
      iv: encrypted.iv,
      tag: encrypted.tag,
      dataHash: encrypted.dataHash
    });

    // Register on-chain metadata
    const event = blockchain.registerRecord({
      caller: recordOwner,
      recordId: recordId || "EHR-" + Date.now(),
      ipfsCID: ipfsRecord.cid,
      dataHash: "0x" + encrypted.dataHash,
      recordType: recordType || "GENERAL_EHR",
      c1: encrypted.c1,
      c2: encrypted.c2
    });

    pushRelay.broadcast("RECORD_REGISTERED", { recordId, event, ipfsRecord });

    return sendJSON(res, 200, {
      success: true,
      recordId: event.recordId,
      ipfsCID: ipfsRecord.cid,
      event,
      encryptionMetadata: {
        iv: encrypted.iv,
        tag: encrypted.tag,
        c1: encrypted.c1,
        c2: encrypted.c2,
        dataHash: encrypted.dataHash
      }
    }, req);
  }

  // 6. Consent Management: Grant Consent with BBS98 Re-Key (Protected)
  if (pathname === '/api/consent/grant' && method === 'POST') {
    const auth = requireAuthentication(req, parsedUrl);
    if (auth.error) {
      return sendJSON(res, auth.statusCode, { error: auth.error }, req);
    }
    const session = auth.session;

    const body = await parseBody(req);
    const { patient, doctor, expiry, reEncryptionKey, delegationHash } = body;

    // Enforce patient ownership independently of request-body fields:
    if (patient && patient.toLowerCase() !== session.address) {
      return sendJSON(res, 403, { error: "Forbidden: only the patient can grant consent for their records" }, req);
    }
    const callerAddress = session.address;
    const targetDoctor = doctor || blockchain.accounts.doctor;
    let rk = reEncryptionKey;
    if (!rk) {
      const isSimTestbed = blockchain.executionMode === "LOCAL_SIMULATION_TESTBED" && !blockchain.isContractConnected;
      const isDemoPair = callerAddress === blockchain.accounts.patient.toLowerCase() &&
                         targetDoctor.toLowerCase() === blockchain.accounts.doctor.toLowerCase();
      if (isSimTestbed && isDemoPair) {
        rk = demoRekey;
      } else {
        return sendJSON(res, 400, {
          error: "Missing reEncryptionKey: client-generated PRE re-encryption key is mandatory outside local simulation demo accounts"
        }, req);
      }
    }

    const event = blockchain.grantDoctorConsent({
      caller: callerAddress,
      doctor: targetDoctor,
      expiry: expiry || (Math.floor(Date.now() / 1000) + 86400 * 30),
      reEncryptionKey: rk,
      delegationHash
    });

    // Verify raw re-encryption key is NEVER returned in response
    return sendJSON(res, 200, {
      success: true,
      event: {
        eventName: event.eventName,
        patient: event.patient,
        doctor: event.doctor,
        delegationHash: event.delegationHash,
        expiry: event.expiry,
        timestamp: event.timestamp
      }
    }, req);
  }

  // 7. Consent Management: Revoke Consent (Protected)
  if (pathname === '/api/consent/revoke' && method === 'POST') {
    const auth = requireAuthentication(req, parsedUrl);
    if (auth.error) {
      return sendJSON(res, auth.statusCode, { error: auth.error }, req);
    }
    const session = auth.session;

    const body = await parseBody(req);
    const { patient, doctor } = body;

    // Enforce patient ownership independently of request-body fields:
    if (patient && patient.toLowerCase() !== session.address) {
      return sendJSON(res, 403, { error: "Forbidden: only the patient can revoke consent for their records" }, req);
    }
    const callerAddress = session.address;

    const event = blockchain.revokeDoctorConsent({
      caller: callerAddress,
      doctor: doctor || blockchain.accounts.doctor
    });

    return sendJSON(res, 200, { success: true, event }, req);
  }

  // 8. Consent Status Query (Protected)
  if (pathname === '/api/consent/status' && method === 'GET') {
    const auth = requireAuthentication(req, parsedUrl);
    if (auth.error) {
      return sendJSON(res, auth.statusCode, { error: auth.error }, req);
    }
    const session = auth.session;

    const patient = (parsedUrl.query.patient || session.address).toLowerCase();
    const doctor = (parsedUrl.query.doctor || blockchain.accounts.doctor).toLowerCase();

    // Enforce authorization: caller must be a party to this consent agreement
    if (session.address !== patient && session.address !== doctor) {
      return sendJSON(res, 403, { error: "Forbidden: caller is not a party to this consent agreement" }, req);
    }

    const status = blockchain.getDoctorConsent(patient, doctor);
    return sendJSON(res, 200, status, req);
  }

  // 9. PRE Proxy Transformation: C_A -> C_B (Protected)
  if (pathname === '/api/crypto/proxy-transform' && method === 'POST') {
    const auth = requireAuthentication(req, parsedUrl);
    if (auth.error) {
      return sendJSON(res, auth.statusCode, { error: auth.error }, req);
    }
    const session = auth.session;

    if (session.role !== 'doctor') {
      return sendJSON(res, 403, { error: "Forbidden: only authorized doctors can execute proxy transformation" }, req);
    }

    const body = await parseBody(req);
    const { recordId, doctor } = body;

    // Require the authenticated doctor's address to match the requested target doctor
    if (doctor && doctor.toLowerCase() !== session.address) {
      return sendJSON(res, 403, { error: "Forbidden: doctor cannot impersonate another doctor address" }, req);
    }

    const record = blockchain.records.get(recordId);
    if (!record) return sendJSON(res, 404, { error: "Record not found" }, req);

    const targetDoctor = session.address;

    const consent = blockchain.getDoctorConsent(record.patient, targetDoctor);
    if (!consent.isAuthorized) {
      return sendJSON(res, 403, { error: "Doctor lacks active patient consent" }, req);
    }

    // Retrieve confidential re-encryption key from in-memory application store
    const rekey = blockchain.getProxyDelegationKey(record.patient, targetDoctor);
    if (!rekey) {
      return sendJSON(res, 403, { error: "Proxy lacks delegation key for transformation" }, req);
    }

    const transformed = prePipeline.proxyTransform(record.c1, record.c2, rekey);
    // Raw re-encryption key is NEVER exposed in the response
    return sendJSON(res, 200, {
      recordId,
      patient: record.patient,
      doctor: targetDoctor,
      c1Prime: transformed.c1Prime,
      c2: transformed.c2,
      ipfsCID: record.ipfsCID
    }, req);
  }

  // 10. Doctor Decrypt Record (Protected)
  if (pathname === '/api/crypto/doctor-decrypt' && method === 'POST') {
    const auth = requireAuthentication(req, parsedUrl);
    if (auth.error) {
      return sendJSON(res, auth.statusCode, { error: auth.error }, req);
    }
    const session = auth.session;

    const body = await parseBody(req);
    const { recordId } = body;

    const record = blockchain.records.get(recordId);
    if (!record) return sendJSON(res, 404, { error: "Record not found" }, req);

    const doctorAddress = session.address;
    const consent = blockchain.getDoctorConsent(record.patient, doctorAddress);
    const em = blockchain.activeEmergencyAccess ? blockchain.activeEmergencyAccess.get(record.patient.toLowerCase()) : null;
    const now = Math.floor(Date.now() / 1000);
    const hasEmergency = em && em.active && em.authorizedDoctor.toLowerCase() === doctorAddress && em.expiry > now;

    if (!consent.isAuthorized && !hasEmergency) {
      return sendJSON(res, 403, { error: "Doctor lacks active patient consent or emergency authorization" }, req);
    }

    // Retrieve confidential delegation key from in-memory application store
    const rekey = blockchain.getProxyDelegationKey(record.patient, doctorAddress);
    if (!rekey && !hasEmergency) {
      return sendJSON(res, 403, { error: "Proxy lacks delegation key for transformation" }, req);
    }

    try {
      const transformed = rekey
        ? prePipeline.proxyTransform(record.c1, record.c2, rekey)
        : { c1Prime: record.c1, c2: record.c2 };

      const encryptedBytes = await ipfs.cat(record.ipfsCID);
      const meta = ipfs.getMetadata(record.ipfsCID);
      if (!meta || !meta.iv || !meta.tag) {
        return sendJSON(res, 422, { success: false, error: "Missing or corrupted encryption metadata in storage adapter" }, req);
      }

      const plaintext = prePipeline.doctorDecryptRecord(
        transformed.c1Prime,
        transformed.c2,
        bobKeys.sk,
        encryptedBytes.toString('hex'),
        meta.iv,
        meta.tag
      );

      return sendJSON(res, 200, {
        success: true,
        recordId,
        plaintext: plaintext.toString('utf-8'),
        contentType: record.recordType
      }, req);
    } catch (err) {
      // FAIL-CLOSED: Strictly return error; NEVER generate fabricated medical diagnoses!
      return sendJSON(res, 422, {
        success: false,
        recordId,
        error: "Medical record decryption failed: authentication tag verification error or corrupted ciphertext (" + err.message + ")"
      }, req);
    }
  }

  // 11. 1-Click Patient Emergency SOS Trigger (Protected)
  if (pathname === '/api/sos/trigger' && method === 'POST') {
    const auth = requireAuthentication(req, parsedUrl);
    if (auth.error) {
      return sendJSON(res, auth.statusCode, { error: auth.error }, req);
    }
    const session = auth.session;

    const body = await parseBody(req);
    const { patient, doctor, vitals, acuteRisk, clientTimestamp } = body;

    // Enforce patient ownership independently of request-body fields:
    if (patient && patient.toLowerCase() !== session.address) {
      return sendJSON(res, 403, { error: "Forbidden: cannot trigger SOS on behalf of another patient" }, req);
    }
    const sosPatient = session.address;
    const targetDoctor = doctor || blockchain.accounts.doctor;

    const alert = teleTriage.triggerEmergencySOS({
      patient: sosPatient,
      doctor: targetDoctor,
      vitals,
      acuteRisk,
      clientTimestamp
    });

    blockchain.dispatchEmergencySOS({
      patient: alert.patient,
      doctor: alert.doctor,
      telemetryCID: "QmSOS-" + alert.callId,
      vitalsHash: "0x" + crypto.randomBytes(32).toString('hex'),
      acuteSeverity: alert.severity,
      telemetryData: alert.telemetry
    });

    return sendJSON(res, 200, { success: true, alert }, req);
  }

  // 12. Doctor Accepts Call (Protected)
  if (pathname === '/api/sos/accept' && method === 'POST') {
    const auth = requireAuthentication(req, parsedUrl);
    if (auth.error) {
      return sendJSON(res, auth.statusCode, { error: auth.error }, req);
    }
    const session = auth.session;
    if (session.role !== 'doctor') {
      return sendJSON(res, 403, { error: "Forbidden: only doctors can accept emergency calls" }, req);
    }

    const body = await parseBody(req);
    const { callId, doctor } = body;
    if (doctor && doctor.toLowerCase() !== session.address) {
      return sendJSON(res, 403, { error: "Forbidden: doctor cannot impersonate another doctor address" }, req);
    }

    const call = teleTriage.getCall(callId);
    if (!call) {
      return sendJSON(res, 404, { error: "Call not found" }, req);
    }

    const doctorAddress = session.address;
    const accepted = teleTriage.acceptCall(callId, doctorAddress);
    return sendJSON(res, 200, { success: true, accepted }, req);
  }

  // 13. WebRTC Signal Exchange (SDP Offer/Answer/ICE Candidate) (Protected)
  if (pathname === '/api/sos/signal' && method === 'POST') {
    const auth = requireAuthentication(req, parsedUrl);
    if (auth.error) {
      return sendJSON(res, auth.statusCode, { error: auth.error }, req);
    }
    const session = auth.session;

    const body = await parseBody(req);
    const { callId, signal } = body;

    const call = teleTriage.getCall(callId);
    if (!call) {
      return sendJSON(res, 404, { error: "Call not found" }, req);
    }

    const callerAddress = session.address;
    const isPatient = call.patient && call.patient.toLowerCase() === callerAddress;
    const isDoctor = (call.doctor && call.doctor.toLowerCase() === callerAddress) ||
                     (call.connectedDoctor && call.connectedDoctor.toLowerCase() === callerAddress);

    if (!isPatient && !isDoctor) {
      return sendJSON(res, 403, { error: "Forbidden: caller is not a participant in this emergency call" }, req);
    }

    const safeSignal = signal && typeof signal === 'object'
      ? { ...signal, senderRole: isPatient ? "patient" : "doctor" }
      : { senderRole: isPatient ? "patient" : "doctor" };

    teleTriage.handleSignal(callId, safeSignal);
    return sendJSON(res, 200, { success: true }, req);
  }

  // 14. Terminate Tele-Triage Call (Protected)
  if (pathname === '/api/sos/terminate' && method === 'POST') {
    const auth = requireAuthentication(req, parsedUrl);
    if (auth.error) {
      return sendJSON(res, auth.statusCode, { error: auth.error }, req);
    }
    const session = auth.session;

    const body = await parseBody(req);
    const { callId, reason } = body;

    const call = teleTriage.getCall(callId);
    if (!call) {
      return sendJSON(res, 404, { error: "Call not found" }, req);
    }

    const callerAddress = session.address;
    const isPatient = call.patient && call.patient.toLowerCase() === callerAddress;
    const isDoctor = (call.doctor && call.doctor.toLowerCase() === callerAddress) ||
                     (call.connectedDoctor && call.connectedDoctor.toLowerCase() === callerAddress);

    if (!isPatient && !isDoctor) {
      return sendJSON(res, 403, { error: "Forbidden: caller is not authorized to terminate this emergency call" }, req);
    }

    const terminated = teleTriage.terminateCall(callId, reason);
    return sendJSON(res, 200, { success: true, terminated }, req);
  }

  // 15. Emergency Precaution Guidance Chat (Protected)
  if (pathname === '/api/sos/precaution' && method === 'POST') {
    const auth = requireAuthentication(req, parsedUrl);
    if (auth.error) {
      return sendJSON(res, auth.statusCode, { error: auth.error }, req);
    }
    const session = auth.session;

    const body = await parseBody(req);
    const { callId, message, actionType } = body;

    const call = teleTriage.getCall(callId);
    if (!call) {
      return sendJSON(res, 404, { error: "Call not found" }, req);
    }

    const callerAddress = session.address;
    const isPatient = call.patient && call.patient.toLowerCase() === callerAddress;
    const isDoctor = (call.doctor && call.doctor.toLowerCase() === callerAddress) ||
                     (call.connectedDoctor && call.connectedDoctor.toLowerCase() === callerAddress);

    if (!isPatient && !isDoctor) {
      return sendJSON(res, 403, { error: "Forbidden: caller is not a participant in this emergency call" }, req);
    }

    // Derive sender identity and role exclusively from the authenticated session
    let derivedRole;
    if (isDoctor && session.role === 'doctor') {
      derivedRole = "doctor";
    } else if (isPatient && session.role === 'patient') {
      derivedRole = "patient";
    } else {
      return sendJSON(res, 403, { error: "Forbidden: session role does not match participant authorization" }, req);
    }

    const msg = teleTriage.sendPrecautionMessage(callId, {
      sender: callerAddress,
      senderRole: derivedRole,
      message: message || (derivedRole === "doctor"
        ? "Emergency notification received. Awaiting assessment by an authorized clinician."
        : "Patient telemetry update received."),
      actionType
    });
    return sendJSON(res, 200, { success: true, msg }, req);
  }

  // 16. Active Calls List (Protected)
  if (pathname === '/api/sos/calls' && method === 'GET') {
    const auth = requireAuthentication(req, parsedUrl);
    if (auth.error) {
      return sendJSON(res, auth.statusCode, { error: auth.error }, req);
    }
    return sendJSON(res, 200, teleTriage.getActiveCalls(), req);
  }

  // 17. Tamper Attack Simulation (Examiner Testbed)
  if (pathname === '/api/tamper/simulate' && method === 'POST') {
    const body = await parseBody(req);
    const {
      attackerWallet,
      recordId,
      fakeCID,
      proxyGatewayIP,
      attackVector
    } = body;

    // Distinguish observed server socket IP from simulated testbed parameter
    const observedSocketIP = clientIP;
    const reportedProxyIP = proxyGatewayIP || "194.26.29.112:8080 (Tor-Exit)";

    const result = blockchain.tamperProtectedUpdate({
      caller: attackerWallet || blockchain.accounts.attacker,
      recordId: recordId || "EHR-2026-9041",
      newCID: fakeCID || "QmMaliciousInjectedCorruptedPayload0000000000",
      newDataHash: "0xdeadbeef1337badc0de",
      proxyGatewayIP: reportedProxyIP,
      observedSocketIP,
      attackVector: attackVector || "UNAUTHORIZED_RECORD_OVERWRITE_INJECTION",
      attackPayload: "0xdeadbeef1337badc0de",
      signatureValid: false
    });

    return sendJSON(res, 200, result, req);
  }

  // 18. Emergency Record Quarantine (Protected)
  if (pathname === '/api/tamper/quarantine' && method === 'POST') {
    const auth = requireAuthentication(req, parsedUrl);
    if (auth.error) {
      return sendJSON(res, auth.statusCode, { error: auth.error }, req);
    }
    const session = auth.session;

    const body = await parseBody(req);
    const { recordId, reason } = body;

    const record = blockchain.records.get(recordId);
    if (!record) {
      return sendJSON(res, 404, { error: "Record not found" }, req);
    }

    const callerAddress = session.address;
    const isOwner = record.patient.toLowerCase() === callerAddress;
    const isSentinel = callerAddress === blockchain.accounts.sentinel.toLowerCase();

    // Enforce explicit record ownership or designated sentinel authorization.
    // Do not grant blanket quarantine permission to every account with a doctor role.
    if (!isOwner && !isSentinel) {
      return sendJSON(res, 403, { error: "Forbidden: only the patient record owner or designated security sentinel can quarantine this record" }, req);
    }

    try {
      const event = blockchain.quarantineRecord({
        caller: callerAddress,
        recordId,
        reason: reason || "Quarantine triggered by Forensic Alert Daemon"
      });
      return sendJSON(res, 200, { success: true, event }, req);
    } catch (e) {
      return sendJSON(res, 400, { success: false, error: e.message }, req);
    }
  }

  // 19. Forensic Incidents Log (Protected)
  if (pathname === '/api/forensics/incidents' && method === 'GET') {
    const auth = requireAuthentication(req, parsedUrl);
    if (auth.error) {
      return sendJSON(res, auth.statusCode, { error: auth.error }, req);
    }
    return sendJSON(res, 200, daemon.getIncidents(), req);
  }

  // 20. Static File Serving (Web3 Clinical Dashboard)
  let filePath = path.join(__dirname, '../client/public', pathname === '/' ? 'index.html' : pathname);

  if (fs.existsSync(filePath) && fs.statSync(filePath).isFile()) {
    const ext = path.extname(filePath).toLowerCase();
    const mimeTypes = {
      '.html': 'text/html',
      '.js': 'text/javascript',
      '.css': 'text/css',
      '.json': 'application/json',
      '.png': 'image/png',
      '.svg': 'image/svg+xml'
    };
    const contentType = mimeTypes[ext] || 'application/octet-stream';
    res.writeHead(200, { 'Content-Type': contentType });
    fs.createReadStream(filePath).pipe(res);
    return;
  }

  // Fallback to index.html for Single Page Application routing
  const indexPath = path.join(__dirname, '../client/public/index.html');
  if (fs.existsSync(indexPath)) {
    res.writeHead(200, { 'Content-Type': 'text/html' });
    fs.createReadStream(indexPath).pipe(res);
    return;
  }

  sendJSON(res, 404, { error: "Resource Not Found" });
});

function startServer(port = PORT, host = '127.0.0.1') {
  return new Promise((resolve) => {
    server.listen(port, host, () => {
      const actualPort = server.address().port;
      console.log(`\n================================================================`);
      console.log(` MedBlock-Share Full-Stack System Operational!`);
      console.log(`================================================================`);
      console.log(` [*] Server URL:              http://${host}:${actualPort}`);
      console.log(` [*] SSE Event Stream:        http://${host}:${actualPort}/api/events`);
      console.log(` [*] Health Diagnostics:      http://${host}:${actualPort}/api/health`);
      console.log(` [*] MIMIC-III Benchmark:     http://${host}:${actualPort}/api/benchmark`);
      console.log(` [*] Patient Alice Address:   ${blockchain.accounts.patient}`);
      console.log(` [*] Doctor Bob Address:      ${blockchain.accounts.doctor}`);
      console.log(` [*] Attacker Eve Address:    ${blockchain.accounts.attacker}`);
      console.log(` [*] Security Sentinel:       ${blockchain.accounts.sentinel}`);
      console.log(`================================================================\n`);
      resolve(server);
    });
  });
}

if (require.main === module) {
  startServer(PORT);
}

module.exports = {
  server,
  startServer,
  blockchain,
  ipfs,
  teleTriage,
  prePipeline,
  pushRelay,
  activeSessions,
  activeNonces,
  DEMO_TOKENS
};
