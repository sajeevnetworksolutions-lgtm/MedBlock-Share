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

require('dotenv').config({ quiet: true });
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { spawn } = require('child_process');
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

const DATA_DIR = process.env.MEDBLOCK_DATA_DIR
  ? path.resolve(process.env.MEDBLOCK_DATA_DIR)
  : path.join(__dirname, '../data');
const PERSIST_RUNTIME_STATE = Boolean(process.env.MEDBLOCK_DATA_DIR) || (require.main === module);

const pushRelay = new PushRelay();
const ipfs = new IPFSNode({
  storageDir: path.join(DATA_DIR, 'ipfs_chunks'),
  ipfsApiUrl: process.env.IPFS_API_URL || null,
  strict: process.env.STRICT_INFRASTRUCTURE === 'true'
});
const blockchain = new BlockchainEngine({
  stateFile: PERSIST_RUNTIME_STATE ? path.join(DATA_DIR, 'blockchain_state.json') : null,
  deploymentFile: PERSIST_RUNTIME_STATE ? path.join(DATA_DIR, 'contract_deployment.json') : null,
  rpcUrl: process.env.RPC_URL || null,
  contractAddress: process.env.CONTRACT_ADDRESS || null,
  strict: process.env.STRICT_INFRASTRUCTURE === 'true'
});
const daemon = new ForensicAlertDaemon(blockchain, pushRelay, {
  stateFile: PERSIST_RUNTIME_STATE ? path.join(DATA_DIR, 'forensic_incidents.json') : null
});
const teleTriage = new TeleTriageHub(pushRelay, {
  stateFile: PERSIST_RUNTIME_STATE ? path.join(DATA_DIR, 'tele_triage_state.json') : null
});
const prePipeline = new MedBlockPipelineJS();

function isSimulationEnvironment() {
  if (process.env.NODE_ENV === 'production') {
    return false;
  }
  if (blockchain.executionMode === 'LOCAL_SIMULATION_TESTBED' && !blockchain.isContractConnected) {
    return true;
  }
  if (blockchain.executionMode === 'EVM_CONTRACT_CONNECTED' && blockchain.chainId === 31337n) {
    return true;
  }
  return false;
}

// Load or generate local simulation testbed keypairs (never hardcoded in source; persisted in gitignored data/ when running standalone)
function loadOrCreateSimulationKeys() {
  const keysPath = path.join(DATA_DIR, 'simulation_keys.json');
  if (PERSIST_RUNTIME_STATE && fs.existsSync(keysPath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(keysPath, 'utf8'));
      if (parsed.aliceKeys?.sk && parsed.bobKeys?.sk) {
        return parsed;
      }
    } catch (e) {}
  }
  const generated = {
    aliceKeys: prePipeline.bbs98.generateKeypair(),
    bobKeys: prePipeline.bbs98.generateKeypair()
  };
  if (PERSIST_RUNTIME_STATE) {
    try {
      if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
      fs.writeFileSync(keysPath, JSON.stringify(generated, null, 2), { encoding: 'utf8', mode: 0o600 });
    } catch (e) {}
  }
  return generated;
}

const { aliceKeys, bobKeys } = loadOrCreateSimulationKeys();
const demoRekey = prePipeline.bbs98.generateRekey(aliceKeys.sk, bobKeys.sk);

// Initialize demo re-encryption delegation in proxy key store (Local Simulation Testbed only)
if (isSimulationEnvironment()) {
  blockchain.delegationKeyStore.set(
    `${blockchain.accounts.patient.toLowerCase()}:${blockchain.accounts.doctor.toLowerCase()}`,
    demoRekey
  );
}

async function ensureDemoRecordSeeded() {
  if (!isSimulationEnvironment()) return;
  const demoRec = blockchain.records.get('EHR-2026-9041');
  if (demoRec && !demoRec.isFrozen && !ipfs.isPinned(demoRec.ipfsCID)) {
    const demoPlaintext = Buffer.from(
      "SYNTHETIC DEMO CLINICAL RECORD (Jane Alice Doe - Non-Real Test Data)\n" +
      "Study: Cardiac CT Baseline & 12-Lead ECG Telemetry\n" +
      "Findings: Sinus tachycardia (138 bpm), ST-elevation monitoring baseline.\n" +
      "Status: Encrypted under Patient Alice PK via AES-256-GCM + BBS98 PRE."
    );
    const enc = prePipeline.encryptMedicalRecord(demoPlaintext, aliceKeys.pk);
    const resChunk = await ipfs.add(Buffer.from(enc.ciphertext, 'hex'), {
      recordId: 'EHR-2026-9041',
      recordType: demoRec.recordType,
      iv: enc.iv,
      tag: enc.tag,
      dataHash: enc.dataHash
    });
    demoRec.ipfsCID = resChunk.cid;
    demoRec.dataHash = "0x" + enc.dataHash;
    demoRec.c1 = enc.c1;
    demoRec.c2 = enc.c2;
    blockchain.saveState();
  }
}

// Pre-seed demo active emergency call only when state is fresh in simulation/dev testbed
if (teleTriage.activeCalls.size === 0) {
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
}

// Cryptographic Authentication, Nonce & Session Token State
const activeNonces = new Map(); // address => { nonce, createdAt }
const activeSessions = new Map(); // token => { address, role, expiresAt, isDemo }
const ipRateLimits = new Map(); // ip => { count, resetAt }

// Explicitly revoked/compromised legacy static demo tokens (must ALWAYS be rejected)
const COMPROMISED_LEGACY_TOKENS = new Set([
  "demo-token-patient-alice-90214",
  "demo-token-doctor-bob-cardiology-771"
]);

// Ephemeral per-process random tokens restricted strictly to LOCAL_SIMULATION_TESTBED
const DEMO_TOKENS = isSimulationEnvironment()
  ? {
      patient: crypto.randomBytes(32).toString('hex'),
      doctor: crypto.randomBytes(32).toString('hex')
    }
  : { patient: null, doctor: null };

if (isSimulationEnvironment()) {
  activeSessions.set(DEMO_TOKENS.patient, {
    address: blockchain.accounts.patient.toLowerCase(),
    role: "patient",
    isDemo: true,
    expiresAt: Date.now() + 7200000 // 2-hour bounded session
  });
  activeSessions.set(DEMO_TOKENS.doctor, {
    address: blockchain.accounts.doctor.toLowerCase(),
    role: "doctor",
    isDemo: true,
    expiresAt: Date.now() + 7200000 // 2-hour bounded session
  });
}

// Persistent User Authentication, Salted Scrypt Credentials & Profile Registry
const USER_PROFILES_FILE = PERSIST_RUNTIME_STATE ? path.join(DATA_DIR, 'user_profiles.json') : null;
const USER_CREDENTIALS_FILE = PERSIST_RUNTIME_STATE ? path.join(DATA_DIR, 'user_credentials.json') : null;
const userProfiles = new Map();
const userCredentials = new Map(); // normalized username/email -> { username, passwordSalt, passwordHash, address, role, failedAttempts, lockedUntil }

function hashPasswordScrypt(password, saltHex = crypto.randomBytes(16).toString('hex')) {
  const derived = crypto.scryptSync(String(password), saltHex, 64).toString('hex');
  return { salt: saltHex, hash: derived };
}

function verifyPasswordScrypt(password, saltHex, expectedHashHex) {
  if (!saltHex || !expectedHashHex) return false;
  const candidate = crypto.scryptSync(String(password), saltHex, 64);
  const expected = Buffer.from(expectedHashHex, 'hex');
  if (candidate.length !== expected.length) return false;
  return crypto.timingSafeEqual(candidate, expected);
}

function saveUserCredentials() {
  if (!USER_CREDENTIALS_FILE) return;
  try {
    if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
    const tmp = USER_CREDENTIALS_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(Array.from(userCredentials.entries()), null, 2), { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmp, USER_CREDENTIALS_FILE);
  } catch (e) {}
}

if (USER_CREDENTIALS_FILE && fs.existsSync(USER_CREDENTIALS_FILE)) {
  try {
    const loadedCreds = JSON.parse(fs.readFileSync(USER_CREDENTIALS_FILE, 'utf8'));
    if (Array.isArray(loadedCreds)) {
      for (const [k, v] of loadedCreds) userCredentials.set(k.toLowerCase(), v);
    }
  } catch (e) {}
}

function saveUserProfiles() {
  if (!USER_PROFILES_FILE) return;
  try {
    if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
    const tmp = USER_PROFILES_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(Array.from(userProfiles.entries()), null, 2), 'utf8');
    fs.renameSync(tmp, USER_PROFILES_FILE);
  } catch (e) {}
}

if (USER_PROFILES_FILE && fs.existsSync(USER_PROFILES_FILE)) {
  try {
    const loaded = JSON.parse(fs.readFileSync(USER_PROFILES_FILE, 'utf8'));
    if (Array.isArray(loaded)) {
      for (const [k, v] of loaded) userProfiles.set(k.toLowerCase(), v);
    }
  } catch (e) {}
}

if (!userProfiles.has(blockchain.accounts.patient.toLowerCase())) {
  userProfiles.set(blockchain.accounts.patient.toLowerCase(), {
    address: blockchain.accounts.patient,
    role: "patient",
    name: "Jane Alice Doe",
    pk: aliceKeys.pk,
    dob: "1988-04-12",
    registeredAt: Date.now() - 86400000
  });
}
if (!userProfiles.has(blockchain.accounts.doctor.toLowerCase())) {
  userProfiles.set(blockchain.accounts.doctor.toLowerCase(), {
    address: blockchain.accounts.doctor,
    role: "doctor",
    name: "Dr. Robert Smith (Cardiology Lead)",
    pk: bobKeys.pk,
    specialty: "Interventional Cardiology",
    registeredAt: Date.now() - 86400000
  });
}
saveUserProfiles();

// Seed simulation-only credential accounts for Alice & Dr. Bob when running in testbed mode
if (isSimulationEnvironment()) {
  if (!userCredentials.has('alice@medblock.local')) {
    const alicePass = hashPasswordScrypt(process.env.MEDBLOCK_ALICE_PASSCODE || 'MedBlock#Alice2026');
    userCredentials.set('alice@medblock.local', {
      username: 'alice@medblock.local',
      passwordSalt: alicePass.salt,
      passwordHash: alicePass.hash,
      address: blockchain.accounts.patient.toLowerCase(),
      role: 'patient',
      isDemoCredential: true,
      failedAttempts: 0,
      lockedUntil: 0
    });
  }
  if (!userCredentials.has('bob@medblock.local')) {
    const bobPass = hashPasswordScrypt(process.env.MEDBLOCK_BOB_PASSCODE || 'MedBlock#Bob2026');
    userCredentials.set('bob@medblock.local', {
      username: 'bob@medblock.local',
      passwordSalt: bobPass.salt,
      passwordHash: bobPass.hash,
      address: blockchain.accounts.doctor.toLowerCase(),
      role: 'doctor',
      isDemoCredential: true,
      failedAttempts: 0,
      lockedUntil: 0
    });
  }
  saveUserCredentials();
}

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

const ALLOWED_CORS_ORIGINS = new Set([
  'http://localhost:4000',
  'http://127.0.0.1:4000',
  'http://localhost:3000',
  'http://127.0.0.1:3000'
]);

function getCORSOrigin(req) {
  const origin = req && req.headers ? req.headers['origin'] : null;
  if (origin && ALLOWED_CORS_ORIGINS.has(origin)) {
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
    token = String(parsedUrl.query.token).trim();
  }

  if (!token) {
    return {
      session: null,
      statusCode: 401,
      error: "Authentication required: missing Bearer token in Authorization header or query parameter"
    };
  }

  if (COMPROMISED_LEGACY_TOKENS.has(token)) {
    return {
      session: null,
      statusCode: 401,
      error: "Authentication failed: legacy compromised demo token has been revoked"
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

  // Ensure demo sessions cannot grant access outside local simulation testbed
  if (session.isDemo && !isSimulationEnvironment()) {
    activeSessions.delete(token);
    return {
      session: null,
      statusCode: 403,
      error: "Forbidden: demo credentials cannot grant access outside local simulation testbed"
    };
  }

  return { session, statusCode: 200, error: null };
}

function sendJSON(res, statusCode, data, req = null) {
  const origin = req ? getCORSOrigin(req) : 'http://127.0.0.1:4000';
  res.writeHead(statusCode, {
    'Content-Type': 'application/json',
    'Access-Control-Allow-Origin': origin,
    'Vary': 'Origin',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'Permissions-Policy': 'geolocation=(), payment=()',
    'Cache-Control': 'no-store'
  });
  res.end(JSON.stringify(data));
}

const MAX_BODY_BYTES = 2 * 1024 * 1024; // 2 MB body cap

function parseBody(req) {
  return new Promise((resolve, reject) => {
    let bytes = 0;
    const chunks = [];
    let aborted = false;

    req.on('data', chunk => {
      if (aborted) return;
      bytes += chunk.length;
      if (bytes > MAX_BODY_BYTES) {
        aborted = true;
        const err = new Error('Request payload exceeds maximum allowed size (2 MB)');
        err.statusCode = 413;
        reject(err);
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (aborted) return;
      const bodyStr = Buffer.concat(chunks).toString('utf8').trim();
      if (!bodyStr) return resolve({});
      try {
        const parsed = JSON.parse(bodyStr);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          const err = new Error('Request body must be a JSON object');
          err.statusCode = 400;
          return reject(err);
        }
        resolve(parsed);
      } catch (e) {
        const err = new Error('Malformed JSON payload');
        err.statusCode = 400;
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

const server = http.createServer(async (req, res) => {
  try {
  const whatwgUrl = new URL(req.url, 'http://127.0.0.1');
  const parsedUrl = {
    pathname: whatwgUrl.pathname,
    query: Object.fromEntries(whatwgUrl.searchParams.entries())
  };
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
      'Vary': 'Origin',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization'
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
      ipfsStatus: ipfs.isKuboConnected
        ? `Live Kubo IPFS HTTP RPC (${ipfs.kuboVersion || 'connected'})`
        : "Deterministic CIDv0 Multihash Chunk Store (Local Content-Addressed Fallback)",
      ipfsBackend: ipfs.storageBackend,
      isKuboConnected: ipfs.isKuboConnected,
      executionMode: blockchain.executionMode,
      isContractConnected: blockchain.isContractConnected,
      contractAddress: blockchain.contractAddress,
      chainId: blockchain.chainId ? blockchain.chainId.toString() : null,
      persistRuntimeState: PERSIST_RUNTIME_STATE,
      network: blockchain.isContractConnected
        ? `EVM Contract Connected (Chain ${blockchain.chainId} @ ${blockchain.contractAddress})`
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
        },
        sentinel: {
          address: blockchain.accounts.sentinel,
          name: "Hospital Security Sentinel"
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

  // 1d. Simulation-Only Demo Session Bootstrap (Strictly gated to LOCAL_SIMULATION_TESTBED / Hardhat 31337 loopback)
  if (pathname === '/api/auth/demo-session' && method === 'POST') {
    if (!isSimulationEnvironment()) {
      return sendJSON(res, 403, { error: "Forbidden: demo session bootstrap is disabled outside local simulation testbed" }, req);
    }
    const remote = req.socket.remoteAddress || '';
    const isDockerBridgeClient = process.env.ALLOW_CONTAINER_DEMO_SESSION === 'true' &&
      /^(::ffff:)?(172\.(1[6-9]|2\d|3[01])|192\.168\.65)\.\d+\.\d+$/.test(remote) &&
      /^(localhost|127\.0\.0\.1)(:\d+)?$/i.test(req.headers.host || '');
    if (!TRUSTED_PROXIES.has(remote) && !isDockerBridgeClient) {
      return sendJSON(res, 403, { error: "Forbidden: demo session bootstrap is restricted to local loopback clients" }, req);
    }
    const body = await parseBody(req);
    const reqRole = (body.role || 'patient').toLowerCase();
    if (reqRole !== 'patient' && reqRole !== 'doctor' && reqRole !== 'sentinel') {
      return sendJSON(res, 400, { error: "Invalid demo role: must be 'patient', 'doctor', or 'sentinel'" }, req);
    }
    const address = (
      reqRole === 'doctor'
        ? blockchain.accounts.doctor
        : (reqRole === 'sentinel' ? blockchain.accounts.sentinel : blockchain.accounts.patient)
    ).toLowerCase();
    const token = crypto.randomBytes(32).toString('hex');
    activeSessions.set(token, {
      address,
      role: reqRole,
      isDemo: true,
      expiresAt: Date.now() + 7200000 // 2-hour session
    });
    const keys = reqRole === 'doctor'
      ? { pk: bobKeys.pk, sk: bobKeys.sk }
      : (reqRole === 'patient' ? { pk: aliceKeys.pk, sk: aliceKeys.sk } : {});
    return sendJSON(res, 200, { success: true, token, address, role: reqRole, ...keys }, req);
  }

  // 2. User Authentication & Registration
  if (pathname === '/api/auth/register' && method === 'POST') {
    const body = await parseBody(req);
    const { address, role, name, pk } = body;
    if (!address || !role) {
      return sendJSON(res, 400, { error: "Address and role are required" }, req);
    }
    if (!ethers.isAddress(address)) {
      return sendJSON(res, 400, { error: "Invalid Ethereum address format" }, req);
    }
    const cleanRole = String(role).toLowerCase();
    if (cleanRole !== 'patient' && cleanRole !== 'doctor') {
      return sendJSON(res, 400, { error: "Invalid role: must be 'patient' or 'doctor'" }, req);
    }
    if (pk && !prePipeline.bbs98.validatePublicKey(pk)) {
      return sendJSON(res, 400, { error: "Invalid BBS98 public key: failed prime-order subgroup validation" }, req);
    }

    const cleanAddr = address.toLowerCase();
    const existing = userProfiles.get(cleanAddr);
    if (existing) {
      const auth = requireAuthentication(req, parsedUrl);
      const isSelfAuth = !auth.error && auth.session.address === cleanAddr;
      const roleChanged = existing.role !== cleanRole;
      const pkChanged = pk && existing.pk !== pk;
      if ((roleChanged || pkChanged) && !isSelfAuth) {
        return sendJSON(res, 409, { error: "Forbidden: cannot alter role or public key of existing registered profile without authentication" }, req);
      }
      const updated = {
        ...existing,
        name: name || existing.name,
        pk: (isSelfAuth && pk) ? pk : existing.pk
      };
      userProfiles.set(cleanAddr, updated);
      saveUserProfiles();
      return sendJSON(res, 200, { success: true, profile: updated }, req);
    }

    const profile = {
      address: ethers.getAddress(cleanAddr),
      role: cleanRole,
      name: name || (cleanRole === "doctor" ? "Dr. Specialist" : "Patient User"),
      pk: pk || (cleanRole === "doctor" ? bobKeys.pk : aliceKeys.pk),
      registeredAt: Date.now()
    };

    userProfiles.set(cleanAddr, profile);
    saveUserProfiles();
    return sendJSON(res, 200, { success: true, profile }, req);
  }

  // 2b. Username/Password Credential Registration (Salted scrypt + Role-Bound Wallet)
  if (pathname === '/api/auth/credentials/register' && method === 'POST') {
    const body = await parseBody(req);
    const { username, password, role, name, pk } = body;
    const cleanUser = String(username || '').trim().toLowerCase();
    if (!/^[a-z0-9._@+-]{3,64}$/.test(cleanUser)) {
      return sendJSON(res, 400, { error: "Username/email must be 3-64 characters using letters, digits, or . _ @ + -" }, req);
    }
    if (typeof password !== 'string' || password.length < 8 || !/[a-zA-Z]/.test(password) || !/[0-9!@#$%^&*()_+\-=]/.test(password)) {
      return sendJSON(res, 400, { error: "Password must be at least 8 characters and include letters plus digits or symbols" }, req);
    }
    const cleanRole = String(role || 'patient').toLowerCase();
    if (cleanRole !== 'patient' && cleanRole !== 'doctor') {
      return sendJSON(res, 400, { error: "Invalid role: must be 'patient' or 'doctor'" }, req);
    }
    if (pk && !prePipeline.bbs98.validatePublicKey(pk)) {
      return sendJSON(res, 400, { error: "Invalid BBS98 public key: failed prime-order subgroup validation" }, req);
    }
    if (userCredentials.has(cleanUser)) {
      return sendJSON(res, 409, { error: "Account with this username already exists" }, req);
    }

    const wallet = ethers.Wallet.createRandom();
    const checksumAddr = wallet.address;
    const cleanAddr = checksumAddr.toLowerCase();
    const defaultKeys = cleanRole === 'doctor' ? bobKeys.pk : aliceKeys.pk;
    const profile = {
      address: checksumAddr,
      role: cleanRole,
      username: cleanUser,
      name: String(name || cleanUser).trim().slice(0, 80),
      pk: pk || defaultKeys,
      registeredAt: Date.now()
    };
    const { salt, hash } = hashPasswordScrypt(password);
    userCredentials.set(cleanUser, {
      username: cleanUser,
      passwordSalt: salt,
      passwordHash: hash,
      address: cleanAddr,
      role: cleanRole,
      isDemoCredential: false,
      failedAttempts: 0,
      lockedUntil: 0
    });
    userProfiles.set(cleanAddr, profile);
    saveUserCredentials();
    saveUserProfiles();

    const sessionToken = crypto.randomBytes(32).toString('hex');
    activeSessions.set(sessionToken, {
      address: cleanAddr,
      role: cleanRole,
      username: cleanUser,
      expiresAt: Date.now() + 7200000
    });

    return sendJSON(res, 200, {
      success: true,
      token: sessionToken,
      profile
    }, req);
  }

  // 2c. Username/Password Credential Login (Timing-Safe Scrypt + Brute-Force Lockout)
  if (pathname === '/api/auth/credentials/login' && method === 'POST') {
    const body = await parseBody(req);
    const cleanUser = String(body.username || '').trim().toLowerCase();
    const password = String(body.password || '');
    if (!cleanUser || !password) {
      return sendJSON(res, 400, { error: "Username and password are required" }, req);
    }

    const cred = userCredentials.get(cleanUser);
    if (!cred) {
      // Constant-time work parity to prevent username timing enumeration
      hashPasswordScrypt(password, '00000000000000000000000000000000');
      return sendJSON(res, 401, { error: "Invalid username or password" }, req);
    }
    if (cred.isDemoCredential && !isSimulationEnvironment()) {
      return sendJSON(res, 403, { error: "Forbidden: demo credentials are disabled outside local simulation testbed" }, req);
    }
    const now = Date.now();
    if (cred.lockedUntil && cred.lockedUntil > now) {
      const waitSec = Math.ceil((cred.lockedUntil - now) / 1000);
      return sendJSON(res, 429, { error: `Account temporarily locked due to repeated failed attempts. Retry in ${waitSec}s.` }, req);
    }

    const valid = verifyPasswordScrypt(password, cred.passwordSalt, cred.passwordHash);
    if (!valid) {
      cred.failedAttempts = (cred.failedAttempts || 0) + 1;
      if (cred.failedAttempts >= 5) {
        cred.lockedUntil = now + 300000; // 5-minute cooldown lockout
      }
      saveUserCredentials();
      const status = cred.failedAttempts >= 5 ? 429 : 401;
      return sendJSON(res, status, {
        error: cred.failedAttempts >= 5
          ? "Account temporarily locked for 5 minutes after 5 consecutive failed attempts"
          : "Invalid username or password"
      }, req);
    }

    cred.failedAttempts = 0;
    cred.lockedUntil = 0;
    saveUserCredentials();

    const cleanAddr = cred.address.toLowerCase();
    const profile = userProfiles.get(cleanAddr) || {
      address: ethers.getAddress(cleanAddr),
      role: cred.role,
      name: cleanUser,
      username: cleanUser
    };

    const sessionToken = crypto.randomBytes(32).toString('hex');
    activeSessions.set(sessionToken, {
      address: cleanAddr,
      role: cred.role,
      username: cleanUser,
      isDemo: Boolean(cred.isDemoCredential),
      expiresAt: now + 7200000
    });

    const simKeys = (cred.isDemoCredential && isSimulationEnvironment())
      ? (cred.role === 'doctor' ? { pk: bobKeys.pk, sk: bobKeys.sk } : { pk: aliceKeys.pk, sk: aliceKeys.sk })
      : {};

    return sendJSON(res, 200, {
      success: true,
      token: sessionToken,
      profile,
      ...simKeys
    }, req);
  }

  // 2d. Session Logout / Immediate Bearer Token Revocation
  if (pathname === '/api/auth/logout' && method === 'POST') {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;
    if (token && activeSessions.has(token)) {
      activeSessions.delete(token);
    }
    return sendJSON(res, 200, { success: true, loggedOut: true }, req);
  }

  if (pathname === '/api/auth/profile' && method === 'GET') {
    const address = parsedUrl.query.address;
    if (!address || !ethers.isAddress(address)) {
      return sendJSON(res, 400, { error: "Valid Ethereum address query parameter required" }, req);
    }
    const profile = userProfiles.get(address.toLowerCase());
    if (profile) return sendJSON(res, 200, profile, req);
    return sendJSON(res, 404, { error: "User profile not found" }, req);
  }

  // 3. Benchmark Results (Reference Paper JSON & Live Execution)
  if (pathname === '/api/benchmark' && method === 'GET') {
    const resultsPath = path.join(__dirname, '../benchmark/mimic3_results.json');
    if (fs.existsSync(resultsPath)) {
      const data = JSON.parse(fs.readFileSync(resultsPath, 'utf8'));
      return sendJSON(res, 200, data, req);
    }
    return sendJSON(res, 404, { error: "Benchmark data not generated yet" }, req);
  }

  if (pathname === '/api/benchmark/live' && method === 'GET') {
    const livePath = path.join(DATA_DIR, 'live_benchmark_results.json');
    if (fs.existsSync(livePath)) {
      const data = JSON.parse(fs.readFileSync(livePath, 'utf8'));
      return sendJSON(res, 200, data, req);
    }
    return sendJSON(res, 404, { error: "No live benchmark run recorded yet" }, req);
  }

  if (pathname === '/api/benchmark/run' && method === 'POST') {
    const body = await parseBody(req);
    const reqSamples = Number(body.samples);
    const samples = Number.isInteger(reqSamples) && reqSamples >= 100 && reqSamples <= 10000 ? reqSamples : 2000;
    const scriptPath = path.join(__dirname, '../benchmark/mimic3_benchmark.py');
    const outPath = path.join(DATA_DIR, 'live_benchmark_results.json');

    try {
      const pythonBin = process.env.PYTHON_BIN || (process.platform === 'win32' ? 'python' : 'python3');
      await new Promise((resolve, reject) => {
        const proc = spawn(pythonBin, [scriptPath, '--samples', String(samples), '--out', outPath], {
          cwd: path.join(__dirname, '..'),
          stdio: ['ignore', 'pipe', 'pipe']
        });
        let stderr = '';
        proc.stderr.on('data', c => { stderr += c.toString(); });
        proc.on('error', reject);
        proc.on('exit', code => {
          if (code === 0) resolve();
          else reject(new Error(stderr || `Benchmark exited with code ${code}`));
        });
      });
      const liveData = JSON.parse(fs.readFileSync(outPath, 'utf8'));
      return sendJSON(res, 200, { success: true, liveRun: liveData }, req);
    } catch (err) {
      return sendJSON(res, 500, { success: false, error: "Live benchmark execution failed: " + err.message }, req);
    }
  }

  // 3b. Doctor Discovery: Consented & Emergency-Authorized Patients and Records (Protected)
  if (pathname === '/api/doctor/patients' && method === 'GET') {
    const auth = requireAuthentication(req, parsedUrl);
    if (auth.error) {
      return sendJSON(res, auth.statusCode, { error: auth.error }, req);
    }
    const session = auth.session;
    if (session.role !== 'doctor' && session.address !== blockchain.accounts.sentinel.toLowerCase()) {
      return sendJSON(res, 403, { error: "Forbidden: only authorized doctors can discover assigned patients" }, req);
    }

    const now = Math.floor(Date.now() / 1000);
    const patientMap = new Map();
    const candidatePatients = new Set();
    for (const rec of blockchain.records.values()) {
      if (rec && rec.patient) candidatePatients.add(rec.patient.toLowerCase());
    }
    for (const pKey of blockchain.patientRecords.keys()) {
      candidatePatients.add(pKey.toLowerCase());
    }

    for (const patLower of candidatePatients) {
      const consent = await blockchain.getDoctorConsentAsync(patLower, session.address);
      const em = blockchain.activeEmergencyAccess ? blockchain.activeEmergencyAccess.get(patLower) : null;
      const hasEmergency = Boolean(em && em.active && em.authorizedDoctor && em.authorizedDoctor.toLowerCase() === session.address && em.expiry > now);
      if (consent.isAuthorized || hasEmergency || session.address === blockchain.accounts.sentinel.toLowerCase()) {
        const ids = blockchain.getPatientRecordIds(patLower);
        const recs = ids.map(id => blockchain.records.get(id)).filter(Boolean);
        const prof = userProfiles.get(patLower);
        patientMap.set(patLower, {
          patientAddress: prof ? prof.address : patLower,
          patientName: prof ? prof.name : 'Registered Patient',
          isConsented: Boolean(consent.isAuthorized),
          consentExpiry: consent.expiry || 0,
          delegationHash: consent.delegationHash || null,
          hasEmergencyAccess: hasEmergency,
          records: recs
        });
      }
    }

    return sendJSON(res, 200, {
      success: true,
      doctor: session.address,
      patients: Array.from(patientMap.values())
    }, req);
  }

  // 3c. Cryptographic Record Integrity & On-Chain Consistency Verification (Protected)
  if (pathname === '/api/records/verify' && method === 'GET') {
    const auth = requireAuthentication(req, parsedUrl);
    if (auth.error) {
      return sendJSON(res, auth.statusCode, { error: auth.error }, req);
    }
    const session = auth.session;
    const recordId = parsedUrl.query.recordId;
    if (!recordId) {
      return sendJSON(res, 400, { error: "recordId query parameter required" }, req);
    }
    const record = blockchain.records.get(recordId);
    if (!record) return sendJSON(res, 404, { error: "Record not found" }, req);

    const patLower = record.patient.toLowerCase();
    const isOwner = session.address === patLower;
    const isSentinel = session.address === blockchain.accounts.sentinel.toLowerCase();
    if (!isOwner && !isSentinel) {
      const consent = await blockchain.getDoctorConsentAsync(record.patient, session.address);
      const em = blockchain.activeEmergencyAccess ? blockchain.activeEmergencyAccess.get(patLower) : null;
      const now = Math.floor(Date.now() / 1000);
      const hasEmergency = Boolean(em && em.active && em.authorizedDoctor && em.authorizedDoctor.toLowerCase() === session.address && em.expiry > now);
      if (session.role !== 'doctor' || (!consent.isAuthorized && !hasEmergency)) {
        return sendJSON(res, 403, { error: "Forbidden: caller lacks authorization to verify this record" }, req);
      }
    }

    const checks = {
      storageBackend: ipfs.storageBackend,
      storageReachable: false,
      kuboPinned: ipfs.isKuboConnected ? false : null,
      cidIntegrity: false,
      metadataValid: false,
      hashMatch: false,
      onChainChecked: blockchain.isContractConnected,
      onChainMatch: null
    };
    let failureReason = null;

    try {
      const encryptedBytes = await ipfs.cat(record.ipfsCID);
      checks.storageReachable = true;
      if (ipfs.isKuboConnected) {
        checks.kuboPinned = await ipfs.verifyKuboPin(record.ipfsCID);
        checks.cidIntegrity = checks.kuboPinned;
      } else {
        checks.cidIntegrity = ipfs.computeCID(encryptedBytes) === record.ipfsCID;
      }
      const meta = ipfs.getMetadata(record.ipfsCID);
      checks.metadataValid = Boolean(meta && meta.iv && meta.tag);
      if (checks.metadataValid) {
        const tagBuf = Buffer.from(meta.tag, 'hex');
        const recomputedSha = crypto.createHash('sha256').update(Buffer.concat([encryptedBytes, tagBuf])).digest('hex');
        const expectedHash = String(record.dataHash || '').replace(/^0x/, '').toLowerCase();
        checks.hashMatch = recomputedSha.toLowerCase() === expectedHash || (meta.dataHash && meta.dataHash.toLowerCase() === expectedHash);
      }
    } catch (err) {
      failureReason = err.message;
    }

    if (blockchain.isContractConnected && blockchain.contract && !record.isFrozen) {
      try {
        const signer = await blockchain._getSignerFor(record.patient);
        const onChainRec = await blockchain.contract.connect(signer).getRecord(recordId);
        checks.onChainMatch = (onChainRec.ipfsCID === record.ipfsCID);
      } catch (err) {
        checks.onChainMatch = false;
        if (!failureReason) failureReason = err.message;
      }
    }

    const verified = checks.storageReachable && checks.cidIntegrity && checks.metadataValid && checks.hashMatch &&
      (!checks.onChainChecked || record.isFrozen || checks.onChainMatch === true);

    return sendJSON(res, 200, {
      success: true,
      recordId: record.recordId,
      ipfsCID: record.ipfsCID,
      isFrozen: Boolean(record.isFrozen),
      verified,
      checks,
      failureReason
    }, req);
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
      const consent = await blockchain.getDoctorConsentAsync(requestedPatient, session.address);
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

  // 4b. Retrieve Encrypted Record Ciphertext & Metadata (Protected)
  if (pathname === '/api/records/ciphertext' && method === 'GET') {
    const auth = requireAuthentication(req, parsedUrl);
    if (auth.error) {
      return sendJSON(res, auth.statusCode, { error: auth.error }, req);
    }
    const session = auth.session;
    const recordId = parsedUrl.query.recordId;
    if (!recordId) {
      return sendJSON(res, 400, { error: "recordId query parameter required" }, req);
    }

    const record = blockchain.records.get(recordId);
    if (!record) return sendJSON(res, 404, { error: "Record not found" }, req);
    if (record.isFrozen) {
      return sendJSON(res, 423, { error: "Record is quarantined due to security alert" }, req);
    }

    const patientLower = record.patient.toLowerCase();
    if (session.address !== patientLower) {
      const isDoctor = session.role === 'doctor';
      const consent = await blockchain.getDoctorConsentAsync(record.patient, session.address);
      const em = blockchain.activeEmergencyAccess ? blockchain.activeEmergencyAccess.get(patientLower) : null;
      const now = Math.floor(Date.now() / 1000);
      const hasEmergency = em && em.active && em.authorizedDoctor.toLowerCase() === session.address && em.expiry > now;
      if (!isDoctor || (!consent.isAuthorized && !hasEmergency)) {
        return sendJSON(res, 403, { error: "Forbidden: caller lacks authorization to retrieve this record ciphertext" }, req);
      }
    }

    try {
      const encryptedBytes = await ipfs.cat(record.ipfsCID);
      const meta = ipfs.getMetadata(record.ipfsCID);
      if (!meta || !meta.iv || !meta.tag) {
        return sendJSON(res, 422, { success: false, error: "Missing or corrupted encryption metadata in storage adapter" }, req);
      }
      return sendJSON(res, 200, {
        success: true,
        recordId: record.recordId,
        patient: record.patient,
        recordType: record.recordType,
        ipfsCID: record.ipfsCID,
        dataHash: record.dataHash,
        c1: record.c1,
        c2: record.c2,
        ciphertext: encryptedBytes.toString('hex'),
        iv: meta.iv,
        tag: meta.tag
      }, req);
    } catch (err) {
      return sendJSON(res, 422, {
        success: false,
        error: "Storage integrity verification failed: " + err.message
      }, req);
    }
  }

  // 5. Upload & Encrypt Medical Record (AES-256-GCM + BBS98) (Protected)
  if (pathname === '/api/records/upload' && method === 'POST') {
    const auth = requireAuthentication(req, parsedUrl);
    if (auth.error) {
      return sendJSON(res, auth.statusCode, { error: auth.error }, req);
    }
    const session = auth.session;

    const body = await parseBody(req);
    const { recordId, patient, recordType, content, fileBase64, encryptedPayload } = body;

    // Enforce patient ownership independently of request-body fields:
    if (patient && patient.toLowerCase() !== session.address) {
      return sendJSON(res, 403, { error: "Forbidden: cannot register records for a different patient address" }, req);
    }
    if (session.role !== 'patient') {
      return sendJSON(res, 403, { error: "Forbidden: only patient accounts can upload patient EHR records" }, req);
    }
    const recordOwner = session.address;
    const cleanRecordId = recordId ? String(recordId).trim() : ("EHR-" + Date.now());
    if (blockchain.records.has(cleanRecordId)) {
      return sendJSON(res, 409, { error: `Record already registered: ${cleanRecordId}` }, req);
    }

    let encrypted;
    if (encryptedPayload && typeof encryptedPayload === 'object') {
      const { ciphertextHex, iv, tag, c1, c2, dataHash } = encryptedPayload;
      if (!ciphertextHex || !/^[0-9a-fA-F]+$/.test(ciphertextHex) || ciphertextHex.length % 2 !== 0) {
        return sendJSON(res, 400, { error: "Invalid client ciphertextHex format" }, req);
      }
      if (!iv || !/^[0-9a-fA-F]{24}$/.test(iv)) {
        return sendJSON(res, 400, { error: "Invalid AES-GCM IV (expected 24 hex characters / 12 bytes)" }, req);
      }
      if (!tag || !/^[0-9a-fA-F]{32}$/.test(tag)) {
        return sendJSON(res, 400, { error: "Invalid AES-GCM auth tag (expected 32 hex characters / 16 bytes)" }, req);
      }
      if (!c1 || !c2) {
        return sendJSON(res, 400, { error: "Missing BBS98 encapsulation fields (c1, c2)" }, req);
      }
      const ctBuf = Buffer.from(ciphertextHex, 'hex');
      const tagBuf = Buffer.from(tag, 'hex');
      const computedHash = crypto.createHash('sha256').update(Buffer.concat([ctBuf, tagBuf])).digest('hex');
      encrypted = {
        ciphertext: ciphertextHex,
        iv,
        tag,
        c1,
        c2,
        dataHash: dataHash ? String(dataHash).replace(/^0x/, '') : computedHash
      };
    } else {
      const dataBuffer = fileBase64
        ? Buffer.from(fileBase64, 'base64')
        : Buffer.from(content || "CONFIDENTIAL EHR TELEMETRY RECORD");

      // Client-side AES-256-GCM + BBS98 Encryption under Patient PK (simulation convenience)
      const profile = userProfiles.get(recordOwner) || {};
      const pk = profile.pk || aliceKeys.pk;
      encrypted = prePipeline.encryptMedicalRecord(dataBuffer, pk);
    }

    // Add Encrypted Chunks to IPFS (with persistent on-disk metadata)
    const ipfsRecord = await ipfs.add(Buffer.from(encrypted.ciphertext, 'hex'), {
      recordId: cleanRecordId,
      recordType: recordType || "GENERAL_EHR",
      iv: encrypted.iv,
      tag: encrypted.tag,
      dataHash: encrypted.dataHash
    });

    // Register on-chain metadata
    let event;
    try {
      event = await blockchain.registerRecordAsync({
        caller: recordOwner,
        recordId: cleanRecordId,
        ipfsCID: ipfsRecord.cid,
        dataHash: "0x" + encrypted.dataHash,
        recordType: recordType || "GENERAL_EHR",
        c1: encrypted.c1,
        c2: encrypted.c2
      });
    } catch (e) {
      return sendJSON(res, 400, { success: false, error: e.message }, req);
    }

    pushRelay.broadcast("RECORD_REGISTERED", { recordId: cleanRecordId, event, ipfsRecord });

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

  // 5b. Authorized Patient Record Update (Protected)
  if (pathname === '/api/records/update' && method === 'POST') {
    const auth = requireAuthentication(req, parsedUrl);
    if (auth.error) {
      return sendJSON(res, auth.statusCode, { error: auth.error }, req);
    }
    const session = auth.session;

    const body = await parseBody(req);
    const { recordId, content, encryptedPayload } = body;
    if (!recordId) {
      return sendJSON(res, 400, { error: "recordId is required" }, req);
    }

    const record = blockchain.records.get(recordId);
    if (!record) return sendJSON(res, 404, { error: "Record not found" }, req);
    if (record.isFrozen) {
      return sendJSON(res, 423, { error: "Record is quarantined due to security alert" }, req);
    }
    if (record.patient.toLowerCase() !== session.address) {
      return sendJSON(res, 403, { error: "Forbidden: only the patient owner can authorize record updates" }, req);
    }

    let encrypted;
    if (encryptedPayload && typeof encryptedPayload === 'object') {
      const { ciphertextHex, iv, tag, c1, c2, dataHash } = encryptedPayload;
      if (!ciphertextHex || !iv || !tag || !c1 || !c2) {
        return sendJSON(res, 400, { error: "Incomplete encryptedPayload fields" }, req);
      }
      const computedHash = crypto.createHash('sha256').update(Buffer.concat([Buffer.from(ciphertextHex, 'hex'), Buffer.from(tag, 'hex')])).digest('hex');
      encrypted = { ciphertext: ciphertextHex, iv, tag, c1, c2, dataHash: dataHash || computedHash };
    } else {
      const profile = userProfiles.get(session.address) || {};
      const pk = profile.pk || aliceKeys.pk;
      encrypted = prePipeline.encryptMedicalRecord(Buffer.from(content || "UPDATED EHR RECORD"), pk);
    }

    const ipfsRecord = await ipfs.add(Buffer.from(encrypted.ciphertext, 'hex'), {
      recordId,
      recordType: record.recordType,
      iv: encrypted.iv,
      tag: encrypted.tag,
      dataHash: encrypted.dataHash
    });

    const updateRes = await blockchain.tamperProtectedUpdateAsync({
      caller: session.address,
      recordId,
      newCID: ipfsRecord.cid,
      newDataHash: "0x" + encrypted.dataHash,
      newC1: encrypted.c1,
      newC2: encrypted.c2,
      signatureValid: true
    });

    return sendJSON(res, 200, {
      success: true,
      recordId,
      ipfsCID: ipfsRecord.cid,
      txHash: updateRes.txHash || null,
      gasUsed: updateRes.gasUsed || null,
      onChain: Boolean(updateRes.onChain),
      record: updateRes.record,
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
    if (!ethers.isAddress(targetDoctor)) {
      return sendJSON(res, 400, { error: "Invalid target doctor Ethereum address" }, req);
    }
    if (targetDoctor.toLowerCase() === callerAddress) {
      return sendJSON(res, 400, { error: "Doctor address cannot be identical to patient address" }, req);
    }

    let rk = reEncryptionKey;
    if (!rk) {
      const isDemoPair = callerAddress === blockchain.accounts.patient.toLowerCase() &&
                         targetDoctor.toLowerCase() === blockchain.accounts.doctor.toLowerCase();
      if (isSimulationEnvironment() && isDemoPair) {
        rk = demoRekey;
      } else {
        return sendJSON(res, 400, {
          error: "Missing reEncryptionKey: client-generated PRE re-encryption key is mandatory outside local simulation demo accounts"
        }, req);
      }
    }

    let event;
    try {
      event = await blockchain.grantDoctorConsentAsync({
        caller: callerAddress,
        doctor: targetDoctor,
        expiry: expiry || (Math.floor(Date.now() / 1000) + 86400 * 30),
        reEncryptionKey: rk,
        delegationHash
      });
    } catch (e) {
      return sendJSON(res, 400, { success: false, error: e.message }, req);
    }

    // Verify raw re-encryption key is NEVER returned in response
    return sendJSON(res, 200, {
      success: true,
      event: {
        eventName: event.eventName,
        patient: event.patient,
        doctor: event.doctor,
        delegationHash: event.delegationHash,
        expiry: event.expiry,
        timestamp: event.timestamp,
        txHash: event.txHash,
        gasUsed: event.gasUsed,
        onChain: Boolean(event.onChain)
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

    const event = await blockchain.revokeDoctorConsentAsync({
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

    const status = await blockchain.getDoctorConsentAsync(patient, doctor);
    const em = blockchain.activeEmergencyAccess ? blockchain.activeEmergencyAccess.get(patient) : null;
    const now = Math.floor(Date.now() / 1000);
    const hasEmergencyAccess = Boolean(em && em.active && em.authorizedDoctor && em.authorizedDoctor.toLowerCase() === doctor && em.expiry > now);
    return sendJSON(res, 200, { ...status, hasEmergencyAccess }, req);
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
    if (record.isFrozen) {
      return sendJSON(res, 423, { error: "Record is quarantined due to security alert" }, req);
    }

    const targetDoctor = session.address;

    const consent = await blockchain.getDoctorConsentAsync(record.patient, targetDoctor);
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

    if (session.role !== 'doctor') {
      return sendJSON(res, 403, { error: "Forbidden: only authorized doctors can decrypt clinical records" }, req);
    }

    const body = await parseBody(req);
    const { recordId } = body;

    const record = blockchain.records.get(recordId);
    if (!record) return sendJSON(res, 404, { error: "Record not found" }, req);
    if (record.isFrozen) {
      return sendJSON(res, 423, { error: "Record is quarantined due to security alert" }, req);
    }

    const doctorAddress = session.address;
    const consent = await blockchain.getDoctorConsentAsync(record.patient, doctorAddress);
    const em = blockchain.activeEmergencyAccess ? blockchain.activeEmergencyAccess.get(record.patient.toLowerCase()) : null;
    const now = Math.floor(Date.now() / 1000);
    const hasEmergency = em && em.active && em.authorizedDoctor.toLowerCase() === doctorAddress && em.expiry > now;

    if (!consent.isAuthorized && !hasEmergency) {
      return sendJSON(res, 403, { error: "Doctor lacks active patient consent or emergency authorization" }, req);
    }

    // Retrieve confidential delegation key from in-memory application store
    const rekey = blockchain.getProxyDelegationKey(record.patient, doctorAddress);
    if (!rekey) {
      return sendJSON(res, 403, { error: "Proxy lacks active delegation key for PRE transformation" }, req);
    }

    if (!isSimulationEnvironment() || doctorAddress !== blockchain.accounts.doctor.toLowerCase()) {
      return sendJSON(res, 400, {
        success: false,
        error: "Server-side decryption helper is restricted to Dr. Bob in local simulation testbed; retrieve transformed ciphertext via /api/crypto/proxy-transform and /api/records/ciphertext and decrypt client-side."
      }, req);
    }

    try {
      const transformed = prePipeline.proxyTransform(record.c1, record.c2, rekey);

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
    if (!ethers.isAddress(targetDoctor)) {
      return sendJSON(res, 400, { error: "Invalid designated doctor Ethereum address" }, req);
    }

    const alert = teleTriage.triggerEmergencySOS({
      patient: sosPatient,
      doctor: targetDoctor,
      vitals,
      acuteRisk,
      clientTimestamp
    });

    const chainAlert = await blockchain.dispatchEmergencySOSAsync({
      patient: alert.patient,
      doctor: alert.doctor,
      telemetryCID: "QmSOS-" + alert.callId,
      vitalsHash: "0x" + crypto.randomBytes(32).toString('hex'),
      acuteSeverity: alert.severity,
      telemetryData: alert.telemetry
    });

    return sendJSON(res, 200, {
      success: true,
      alert: {
        ...alert,
        txHash: chainAlert.txHash,
        blockNumber: chainAlert.blockNumber,
        gasUsed: chainAlert.gasUsed,
        onChain: Boolean(chainAlert.onChain)
      }
    }, req);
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
    if (call.status === 'TERMINATED') {
      return sendJSON(res, 409, { error: "Call has already been terminated" }, req);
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
    if (call.status === 'TERMINATED') {
      return sendJSON(res, 409, { error: "Cannot exchange signaling on a terminated call" }, req);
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
    if (call.status === 'TERMINATED') {
      return sendJSON(res, 409, { error: "Call is already terminated" }, req);
    }

    const callerAddress = session.address;
    const isPatient = call.patient && call.patient.toLowerCase() === callerAddress;
    const isDoctor = (call.doctor && call.doctor.toLowerCase() === callerAddress) ||
                     (call.connectedDoctor && call.connectedDoctor.toLowerCase() === callerAddress);

    if (!isPatient && !isDoctor) {
      return sendJSON(res, 403, { error: "Forbidden: caller is not authorized to terminate this emergency call" }, req);
    }

    const terminated = teleTriage.terminateCall(callId, reason);
    const patKey = call.patient ? call.patient.toLowerCase() : null;
    if (patKey) {
      const hasOtherActive = teleTriage.getActiveCalls().some(
        c => c.status !== 'TERMINATED' && c.patient && c.patient.toLowerCase() === patKey
      );
      if (!hasOtherActive) {
        const em = blockchain.activeEmergencyAccess.get(patKey);
        blockchain.activeEmergencyAccess.delete(patKey);
        if (blockchain.isContractConnected && em && em.authorizedDoctor) {
          const regular = await blockchain.getDoctorConsentAsync(patKey, em.authorizedDoctor);
          if (!regular.isAuthorized) {
            try {
              await blockchain.revokeDoctorConsentAsync({ caller: patKey, doctor: em.authorizedDoctor });
            } catch (e) {}
          }
        }
        blockchain.saveState();
      }
    }
    return sendJSON(res, 200, { success: true, terminated }, req);
  }

  // 14b. Explicit Patient Emergency Access Override Revocation (Protected)
  if (pathname === '/api/sos/revoke-emergency' && method === 'POST') {
    const auth = requireAuthentication(req, parsedUrl);
    if (auth.error) {
      return sendJSON(res, auth.statusCode, { error: auth.error }, req);
    }
    const session = auth.session;
    if (session.role !== 'patient') {
      return sendJSON(res, 403, { error: "Forbidden: only the patient can revoke emergency override access" }, req);
    }
    const patKey = session.address;
    const em = blockchain.activeEmergencyAccess.get(patKey);
    blockchain.activeEmergencyAccess.delete(patKey);

    // Terminate any active SOS sessions owned by this patient
    const endedCalls = [];
    for (const c of teleTriage.getActiveCalls()) {
      if (c.status !== 'TERMINATED' && c.patient && c.patient.toLowerCase() === patKey) {
        const t = teleTriage.terminateCall(c.callId, 'PATIENT_REVOKED_EMERGENCY_ACCESS');
        if (t) endedCalls.push(c.callId);
      }
    }

    if (blockchain.isContractConnected && em && em.authorizedDoctor) {
      const regular = await blockchain.getDoctorConsentAsync(patKey, em.authorizedDoctor);
      if (!regular.isAuthorized) {
        try {
          await blockchain.revokeDoctorConsentAsync({ caller: patKey, doctor: em.authorizedDoctor });
        } catch (e) {}
      }
    }
    blockchain.saveState();
    pushRelay.broadcast("EMERGENCY_ACCESS_REVOKED", { patient: patKey, endedCalls });
    return sendJSON(res, 200, { success: true, revoked: true, endedCalls }, req);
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
    if (call.status === 'TERMINATED') {
      return sendJSON(res, 409, { error: "Cannot send guidance to a terminated call" }, req);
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

  // 16. Active Calls List (Protected & Scoped to Participant)
  if (pathname === '/api/sos/calls' && method === 'GET') {
    const auth = requireAuthentication(req, parsedUrl);
    if (auth.error) {
      return sendJSON(res, auth.statusCode, { error: auth.error }, req);
    }
    const session = auth.session;
    const isSentinel = session.address === blockchain.accounts.sentinel.toLowerCase();
    const visibleCalls = teleTriage.getActiveCalls().filter(c => {
      if (isSentinel) return true;
      return (c.patient && c.patient.toLowerCase() === session.address) ||
             (c.doctor && c.doctor.toLowerCase() === session.address) ||
             (c.connectedDoctor && c.connectedDoctor.toLowerCase() === session.address);
    });
    return sendJSON(res, 200, visibleCalls, req);
  }

  // 17. Tamper Attack Simulation (Examiner Testbed - Restricted to Local Simulation Testbed & Authenticated)
  if (pathname === '/api/tamper/simulate' && method === 'POST') {
    if (!isSimulationEnvironment()) {
      return sendJSON(res, 403, { error: "Forbidden: tamper simulation endpoint is disabled outside local simulation testbed" }, req);
    }
    const auth = requireAuthentication(req, parsedUrl);
    if (auth.error) {
      return sendJSON(res, auth.statusCode, { error: auth.error }, req);
    }

    const body = await parseBody(req);
    const {
      attackerWallet,
      recordId,
      fakeCID,
      proxyGatewayIP,
      attackVector
    } = body;

    const targetRecordId = recordId || "EHR-2026-9041";
    const targetRecord = blockchain.records.get(targetRecordId);
    if (!targetRecord) {
      return sendJSON(res, 404, { success: false, error: `Target record ${targetRecordId} does not exist` }, req);
    }
    if (targetRecord.isFrozen) {
      return sendJSON(res, 423, { success: false, error: `Target record ${targetRecordId} is quarantined` }, req);
    }

    // Distinguish observed server socket IP from simulated testbed parameter
    const observedSocketIP = clientIP;
    const reportedProxyIP = proxyGatewayIP || "194.26.29.112:8080 (Tor-Exit)";

    try {
      const result = await blockchain.tamperProtectedUpdateAsync({
        caller: attackerWallet || blockchain.accounts.attacker,
        recordId: targetRecordId,
        newCID: fakeCID || "QmMaliciousInjectedCorruptedPayload0000000000",
        newDataHash: "0xdeadbeef1337badc0de",
        proxyGatewayIP: reportedProxyIP,
        observedSocketIP,
        attackVector: attackVector || "UNAUTHORIZED_RECORD_OVERWRITE_INJECTION",
        attackPayload: "0xdeadbeef1337badc0de",
        signatureValid: false
      });

      return sendJSON(res, 200, result, req);
    } catch (err) {
      return sendJSON(res, 400, { success: false, error: err.message }, req);
    }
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
      const event = await blockchain.quarantineRecordAsync({
        caller: callerAddress,
        recordId,
        reason: reason || "Quarantine triggered by Forensic Alert Daemon"
      });
      return sendJSON(res, 200, { success: true, event }, req);
    } catch (e) {
      return sendJSON(res, 400, { success: false, error: e.message }, req);
    }
  }

  // 19. Forensic Incidents Log (Protected & Scoped to Authorized Parties)
  if (pathname === '/api/forensics/incidents' && method === 'GET') {
    const auth = requireAuthentication(req, parsedUrl);
    if (auth.error) {
      return sendJSON(res, auth.statusCode, { error: auth.error }, req);
    }
    const session = auth.session;
    const isSentinel = session.address === blockchain.accounts.sentinel.toLowerCase();
    const visibleIncidents = [];
    for (const inc of daemon.getIncidents()) {
      if (isSentinel) {
        visibleIncidents.push(inc);
        continue;
      }
      const targetPatient = inc.targetPatient ? inc.targetPatient.toLowerCase() : '';
      if (targetPatient === session.address) {
        visibleIncidents.push(inc);
        continue;
      }
      if (session.role === 'doctor') {
        const consent = await blockchain.getDoctorConsentAsync(targetPatient, session.address);
        if (consent.isAuthorized) visibleIncidents.push(inc);
      }
    }
    return sendJSON(res, 200, visibleIncidents, req);
  }

  // 20. Static File Serving (Web3 Clinical Dashboard - Path Traversal Protected)
  const publicRoot = path.resolve(__dirname, '../client/public');
  const rawPathname = (req.url || '/').split('?')[0];
  let cleanPathname;
  try {
    cleanPathname = decodeURIComponent(rawPathname || '/');
  } catch (e) {
    return sendJSON(res, 400, { error: "Invalid URI encoding" }, req);
  }
  if (
    cleanPathname.includes('..') ||
    cleanPathname.includes('\\') ||
    cleanPathname.includes('\0') ||
    path.basename(cleanPathname).startsWith('.')
  ) {
    return sendJSON(res, 403, { error: "Forbidden: invalid file path" }, req);
  }

  const relativePath = cleanPathname === '/' ? 'index.html' : cleanPathname.replace(/^[/]+/, '');
  const resolvedFilePath = path.resolve(publicRoot, relativePath);
  if (resolvedFilePath !== publicRoot && !resolvedFilePath.startsWith(publicRoot + path.sep)) {
    return sendJSON(res, 403, { error: "Forbidden: path traversal rejected" }, req);
  }

  if (fs.existsSync(resolvedFilePath) && fs.statSync(resolvedFilePath).isFile()) {
    const ext = path.extname(resolvedFilePath).toLowerCase();
    const mimeTypes = {
      '.html': 'text/html',
      '.js': 'text/javascript',
      '.css': 'text/css',
      '.json': 'application/json',
      '.png': 'image/png',
      '.svg': 'image/svg+xml'
    };
    const contentType = mimeTypes[ext] || 'application/octet-stream';
    res.writeHead(200, {
      'Content-Type': contentType,
      'Cache-Control': ext === '.html' ? 'no-cache, no-store, must-revalidate' : 'public, max-age=300',
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'strict-origin-when-cross-origin'
    });
    fs.createReadStream(resolvedFilePath).pipe(res);
    return;
  }

  // Fallback to index.html for extensionless Single Page Application routes (non-API routes)
  if (!cleanPathname.startsWith('/api/') && !path.extname(cleanPathname)) {
    const indexPath = path.join(publicRoot, 'index.html');
    if (fs.existsSync(indexPath)) {
      res.writeHead(200, {
        'Content-Type': 'text/html',
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY'
      });
      fs.createReadStream(indexPath).pipe(res);
      return;
    }
  }

  sendJSON(res, 404, { error: "Resource Not Found" }, req);
  } catch (err) {
    const status = err && err.statusCode ? err.statusCode : 500;
    if (!res.headersSent) {
      sendJSON(res, status, { error: err.message || "Internal Server Error" }, req);
    } else if (!res.writableEnded) {
      res.end();
    }
  }
});

async function startServer(port = PORT, host = process.env.HOST || '127.0.0.1') {
  await ipfs.initConnection();
  await ensureDemoRecordSeeded();
  await blockchain.connectContract();
  return new Promise((resolve) => {
    server.listen(port, host, () => {
      const actualPort = server.address().port;
      console.log(`\n================================================================`);
      console.log(` MedBlock-Share Full-Stack System Operational!`);
      console.log(`================================================================`);
      console.log(` [*] Server URL:              http://${host}:${actualPort}`);
      console.log(` [*] Execution Mode:          ${blockchain.executionMode}${blockchain.contractAddress ? ' (' + blockchain.contractAddress + ')' : ''}`);
      console.log(` [*] Storage Backend:         ${ipfs.storageBackend}`);
      console.log(` [*] SSE Event Stream:        http://${host}:${actualPort}/api/events`);
      console.log(` [*] Health Diagnostics:      http://${host}:${actualPort}/api/health`);
      console.log(` [*] Synthetic ICU Bench:     http://${host}:${actualPort}/api/benchmark`);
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
  startServer(PORT).catch(err => {
    console.error('[-] Fatal server startup error:', err.message);
    process.exit(1);
  });
  const gracefulShutdown = () => {
    blockchain.saveState();
    daemon.saveIncidents();
    teleTriage.saveState();
    saveUserProfiles();
    saveUserCredentials();
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 2000).unref();
  };
  process.on('SIGINT', gracefulShutdown);
  process.on('SIGTERM', gracefulShutdown);
}

module.exports = {
  server,
  startServer,
  blockchain,
  ipfs,
  daemon,
  teleTriage,
  prePipeline,
  pushRelay,
  activeSessions,
  activeNonces,
  DEMO_TOKENS,
  userProfiles,
  isSimulationEnvironment
};
