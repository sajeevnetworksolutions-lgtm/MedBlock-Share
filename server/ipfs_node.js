/**
 * MedBlock-Share: Content-Addressed Storage Adapter (Kubo IPFS HTTP RPC + Local CIDv0 Fallback)
 *
 * MODES:
 *   1. LIVE_KUBO_IPFS_HTTP_RPC:
 *      When IPFS_API_URL (e.g., http://127.0.0.1:5001) is configured and reachable, chunks are
 *      pinned via Kubo RPC `/api/v0/add?pin=true&cid-version=0` and retrieved via `/api/v0/cat`.
 *   2. LOCAL_CONTENT_ADDRESSED_FALLBACK:
 *      When no Kubo daemon is configured/reachable (and STRICT_INFRASTRUCTURE != true),
 *      computes deterministic CIDv0 multihashes Base58(0x12, 0x20, SHA256(data)) and stores
 *      encrypted AES-256-GCM chunks and `.meta.json` descriptors in local disk storage.
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

// Base58 encoder for IPFS CIDs
const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

function toBase58(buffer) {
  let digits = [0];
  for (let i = 0; i < buffer.length; i++) {
    let carry = buffer[i];
    for (let j = 0; j < digits.length; j++) {
      carry += digits[j] << 8;
      digits[j] = carry % 58;
      carry = (carry / 58) | 0;
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = (carry / 58) | 0;
    }
  }
  let leadingZeros = 0;
  for (let i = 0; i < buffer.length && buffer[i] === 0; i++) {
    leadingZeros++;
  }
  let str = '';
  for (let i = 0; i < leadingZeros; i++) str += '1';
  for (let i = digits.length - 1; i >= 0; i--) {
    str += BASE58_ALPHABET[digits[i]];
  }
  return str;
}

class IPFSNode {
  constructor(storageDirOrOptions) {
    const opts = typeof storageDirOrOptions === 'string'
      ? { storageDir: storageDirOrOptions }
      : (storageDirOrOptions || {});

    this.storageDir = path.resolve(opts.storageDir || path.join(__dirname, '../data/ipfs_chunks'));
    if (!fs.existsSync(this.storageDir)) {
      fs.mkdirSync(this.storageDir, { recursive: true });
    }
    this.ipfsApiUrl = (opts.ipfsApiUrl !== undefined ? opts.ipfsApiUrl : process.env.IPFS_API_URL) || null;
    if (this.ipfsApiUrl) {
      this.ipfsApiUrl = String(this.ipfsApiUrl).replace(/\/+$/, '');
    }
    this.strict = opts.strict !== undefined ? Boolean(opts.strict) : (process.env.STRICT_INFRASTRUCTURE === 'true');
    this.isKuboConnected = false;
    this.kuboVersion = null;
    this.storageBackend = 'LOCAL_CONTENT_ADDRESSED_FALLBACK';

    this.pinnedCIDs = new Map();
    this.loadMetadataFromDisk();
  }

  /**
   * Probes configured Kubo IPFS RPC API (/api/v0/version).
   */
  async initConnection() {
    if (!this.ipfsApiUrl) {
      this.isKuboConnected = false;
      this.storageBackend = 'LOCAL_CONTENT_ADDRESSED_FALLBACK';
      return { connected: false, backend: this.storageBackend };
    }

    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 3000);
      const res = await fetch(`${this.ipfsApiUrl}/api/v0/version`, {
        method: 'POST',
        signal: controller.signal
      });
      clearTimeout(timer);
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      const info = await res.json();
      this.isKuboConnected = true;
      this.kuboVersion = info.Version || 'unknown';
      this.storageBackend = 'LIVE_KUBO_IPFS_HTTP_RPC';
      return { connected: true, backend: this.storageBackend, version: this.kuboVersion };
    } catch (err) {
      this.isKuboConnected = false;
      this.storageBackend = 'LOCAL_CONTENT_ADDRESSED_FALLBACK';
      const msg = `Kubo IPFS RPC unreachable at ${this.ipfsApiUrl}: ${err.message}`;
      if (this.strict) {
        throw new Error(`STRICT_INFRASTRUCTURE error: ${msg}`);
      }
      console.warn(`[IPFS] Warning: ${msg}. Using local content-addressed CIDv0 fallback.`);
      return { connected: false, backend: this.storageBackend, error: err.message };
    }
  }

  /**
   * Validates CID format and ensures resolved path remains strictly within storageDir.
   */
  _resolveSafePath(cid, suffix) {
    if (typeof cid !== 'string' || !/^[1-9A-HJ-NP-Za-km-z]{16,80}$/.test(cid)) {
      throw new Error(`Invalid IPFS CID format: ${String(cid)}`);
    }
    const target = path.resolve(this.storageDir, `${cid}${suffix}`);
    if (!target.startsWith(this.storageDir + path.sep)) {
      throw new Error(`Path traversal rejected for CID: ${cid}`);
    }
    return target;
  }

  /**
   * Reloads persistent metadata from disk on startup to ensure restart-resilience.
   */
  loadMetadataFromDisk() {
    try {
      const files = fs.readdirSync(this.storageDir);
      for (const file of files) {
        if (file.endsWith('.meta.json')) {
          const cid = file.slice(0, -10);
          try {
            const raw = fs.readFileSync(path.join(this.storageDir, file), 'utf8');
            const record = JSON.parse(raw);
            this.pinnedCIDs.set(cid, record);
          } catch (e) {
            console.error(`[IPFS] Warning: Failed to parse metadata file ${file}:`, e.message);
          }
        }
      }
    } catch (e) {
      console.error("[IPFS] Warning: Could not scan storage directory for metadata:", e.message);
    }
  }

  /**
   * Generates IPFS CIDv0 for raw data: Base58(0x12, 0x20, SHA256(data))
   */
  computeCID(buffer) {
    const sha256 = crypto.createHash('sha256').update(buffer).digest();
    const multihash = Buffer.concat([Buffer.from([0x12, 0x20]), sha256]);
    return toBase58(multihash);
  }

  /**
   * Adds and pins encrypted chunk to Kubo IPFS (if connected) and local metadata index.
   */
  async add(buffer, metadata = {}) {
    let cid = this.computeCID(buffer);
    let backend = 'LOCAL_CONTENT_ADDRESSED_FALLBACK';

    if (this.isKuboConnected && this.ipfsApiUrl) {
      const form = new FormData();
      form.append('file', new Blob([buffer]), 'encrypted_ehr_payload.bin');
      const res = await fetch(`${this.ipfsApiUrl}/api/v0/add?pin=true&cid-version=0&raw-leaves=false`, {
        method: 'POST',
        body: form
      });
      if (!res.ok) {
        throw new Error(`Kubo IPFS add failed with HTTP ${res.status}`);
      }
      const kuboRes = await res.json();
      if (kuboRes && kuboRes.Hash) {
        cid = kuboRes.Hash;
      }
      backend = 'LIVE_KUBO_IPFS_HTTP_RPC';
    }

    const dataPath = this._resolveSafePath(cid, '.dat');
    const metaPath = this._resolveSafePath(cid, '.meta.json');

    // Persist local encrypted mirror when in local fallback mode (and metadata descriptor in both modes)
    if (backend === 'LOCAL_CONTENT_ADDRESSED_FALLBACK') {
      fs.writeFileSync(dataPath, buffer);
    }

    const record = {
      cid,
      size: buffer.length,
      timestamp: Date.now(),
      pinned: true,
      backend,
      metadata
    };

    fs.writeFileSync(metaPath, JSON.stringify(record, null, 2), 'utf8');
    this.pinnedCIDs.set(cid, record);
    return record;
  }

  /**
   * Retrieves content by CID with multihash integrity verification
   */
  async cat(cid) {
    const metaPath = this._resolveSafePath(cid, '.meta.json');
    let metaRecord = null;
    if (fs.existsSync(metaPath)) {
      try {
        metaRecord = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
      } catch (e) {}
    }

    if (this.isKuboConnected && this.ipfsApiUrl && (this.strict || !metaRecord || metaRecord.backend === 'LIVE_KUBO_IPFS_HTTP_RPC')) {
      const res = await fetch(`${this.ipfsApiUrl}/api/v0/cat?arg=${encodeURIComponent(cid)}`, {
        method: 'POST'
      });
      if (!res.ok) {
        throw new Error(`Kubo IPFS cat failed for CID ${cid}: HTTP ${res.status}`);
      }
      const ab = await res.arrayBuffer();
      const data = Buffer.from(ab);
      if (metaRecord && typeof metaRecord.size === 'number' && data.length !== metaRecord.size) {
        throw new Error(`Kubo payload size mismatch for CID ${cid}: expected ${metaRecord.size}, got ${data.length}`);
      }
      return data;
    }

    if (this.strict && this.ipfsApiUrl) {
      throw new Error(`STRICT_INFRASTRUCTURE violation: Kubo IPFS retrieval failed or disabled for CID ${cid}`);
    }

    const dataPath = this._resolveSafePath(cid, '.dat');
    if (!fs.existsSync(dataPath)) {
      throw new Error(`IPFS CID not found: ${cid}`);
    }
    const data = fs.readFileSync(dataPath);
    // Strict integrity verification against CIDv0 multihash
    const computedCID = this.computeCID(data);
    if (computedCID !== cid) {
      throw new Error(`IPFS integrity verification failure: computed CID ${computedCID} does not match requested ${cid}`);
    }
    return data;
  }

  /**
   * Verifies directly against Kubo IPFS RPC whether CID is pinned in Kubo.
   */
  async verifyKuboPin(cid) {
    if (!this.isKuboConnected || !this.ipfsApiUrl) {
      return false;
    }
    try {
      const res = await fetch(`${this.ipfsApiUrl}/api/v0/pin/ls?arg=${encodeURIComponent(cid)}`, {
        method: 'POST'
      });
      if (!res.ok) return false;
      const body = await res.json();
      return Boolean(body && body.Keys && body.Keys[cid]);
    } catch (e) {
      return false;
    }
  }

  /**
   * Retrieves persisted metadata for CID
   */
  getMetadata(cid) {
    const metaPath = this._resolveSafePath(cid, '.meta.json');
    if (!fs.existsSync(metaPath)) {
      this.pinnedCIDs.delete(cid);
      throw new Error(`Missing storage metadata for CID: ${cid}`);
    }
    try {
      const raw = fs.readFileSync(metaPath, 'utf8');
      const record = JSON.parse(raw);
      this.pinnedCIDs.set(cid, record);
      return record.metadata || {};
    } catch (e) {
      throw new Error(`Corrupted storage metadata for CID: ${cid}`);
    }
  }

  /**
   * Check if CID is pinned in the active storage backend
   */
  isPinned(cid) {
    const metaPath = this._resolveSafePath(cid, '.meta.json');
    const dataPath = this._resolveSafePath(cid, '.dat');
    if (this.isKuboConnected && fs.existsSync(metaPath)) {
      try {
        const rec = JSON.parse(fs.readFileSync(metaPath, 'utf8'));
        if (rec && rec.backend === 'LIVE_KUBO_IPFS_HTTP_RPC') {
          return true;
        }
      } catch (e) {}
      return false;
    }
    return fs.existsSync(dataPath);
  }
}

module.exports = { IPFSNode, toBase58 };
