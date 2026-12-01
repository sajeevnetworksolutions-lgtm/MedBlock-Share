/**
 * MedBlock-Share: Local Content-Addressed Storage Adapter (Development / IPFS Emulation)
 *
 * SCOPE & VERIFICATION STATUS:
 *   - Computes deterministic, standard-compliant IPFS CIDv0 multihashes: Base58(0x12, 0x20, SHA256(data))
 *   - Stores encrypted AES-256-GCM chunks on the local filesystem for offline development and testing.
 *   - PRODUCTION UPGRADE: To connect a live distributed IPFS node (Kubo daemon) or remote pinning
 *     service (e.g., Pinata, Infura, web3.storage), configure IPFS_GATEWAY_URL and POST chunks to
 *     `/api/v0/add?pin=true`.
 *   - LIMITATION: Multi-node decentralized pinning is not verified by this local adapter. Local
 *     unpinning or file deletion does not guarantee removal from third-party IPFS swarm peers that
 *     may have cached or replicated the ciphertext multihash.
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
  constructor(storageDir) {
    this.storageDir = path.resolve(storageDir || path.join(__dirname, '../data/ipfs_chunks'));
    if (!fs.existsSync(this.storageDir)) {
      fs.mkdirSync(this.storageDir, { recursive: true });
    }
    this.pinnedCIDs = new Map();
    this.loadMetadataFromDisk();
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
   * Adds and pins encrypted chunk to IPFS with persistent on-disk metadata
   */
  async add(buffer, metadata = {}) {
    const cid = this.computeCID(buffer);
    const dataPath = this._resolveSafePath(cid, '.dat');
    const metaPath = this._resolveSafePath(cid, '.meta.json');

    fs.writeFileSync(dataPath, buffer);

    const record = {
      cid,
      size: buffer.length,
      timestamp: Date.now(),
      pinned: true,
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
   * Check if CID is pinned
   */
  isPinned(cid) {
    const dataPath = this._resolveSafePath(cid, '.dat');
    return fs.existsSync(dataPath);
  }
}

module.exports = { IPFSNode, toBase58 };
