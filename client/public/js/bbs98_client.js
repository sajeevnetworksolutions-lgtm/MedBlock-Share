/**
 * MedBlock-Share: Browser Client-Side BBS98 Proxy Re-Encryption + WebCrypto AES-256-GCM
 * Uses identical safe prime p = 2q + 1 and subgroup generator g = 4 as Node.js (bbs98.js)
 * and Python (bbs98_pre.py) so client-encrypted ciphertexts interoperate seamlessly.
 */

(function (global) {
  const P_HEX = "1b41b6328701822e3bdcc58c1d116bc5f4f2ff624eb4a6ea2b3f7aa1a7d3bb78b";
  const Q_HEX = "da0db194380c1171dee62c60e88b5e2fa797fb1275a5375159fbd50d3e9ddbc5";
  const P = BigInt("0x" + P_HEX);
  const Q = BigInt("0x" + Q_HEX);
  const G = 4n;

  function modPow(base, exp, mod) {
    let res = 1n;
    base = ((base % mod) + mod) % mod;
    exp = BigInt(exp);
    while (exp > 0n) {
      if (exp % 2n === 1n) res = (res * base) % mod;
      base = (base * base) % mod;
      exp = exp / 2n;
    }
    return res;
  }

  function modInverse(a, m) {
    a = ((a % m) + m) % m;
    let m0 = m, y = 0n, x = 1n;
    if (m === 1n) return 0n;
    while (a > 1n) {
      const q = a / m;
      let t = m;
      m = a % m;
      a = t;
      t = y;
      y = x - q * y;
      x = t;
    }
    if (x < 0n) x += m0;
    return x;
  }

  function bytesToHex(uint8) {
    return Array.from(uint8, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function hexToBytes(hex) {
    const clean = String(hex || "").replace(/^0x/, "");
    if (clean.length % 2 !== 0) throw new Error("Invalid hex string length");
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function randBigInt(max) {
    const byteLen = Math.ceil(max.toString(16).length / 2);
    while (true) {
      const buf = new Uint8Array(byteLen);
      global.crypto.getRandomValues(buf);
      const val = BigInt("0x" + bytesToHex(buf)) % max;
      if (val >= 2n) return val;
    }
  }

  class BBS98BrowserEngine {
    constructor(p = P, g = G, q = Q) {
      this.p = p;
      this.g = g;
      this.q = q;
    }

    validatePublicKey(pkHex) {
      try {
        const pk = BigInt(pkHex);
        if (pk < 2n || pk >= this.p - 1n) return false;
        return modPow(pk, this.q, this.p) === 1n;
      } catch (e) {
        return false;
      }
    }

    generateKeypair() {
      const sk = randBigInt(this.q - 1n);
      const pk = modPow(this.g, sk, this.p);
      return {
        sk: "0x" + sk.toString(16),
        pk: "0x" + pk.toString(16)
      };
    }

    generateRekey(skAHex, skBHex) {
      const skA = BigInt(skAHex);
      const skB = BigInt(skBHex);
      if (skA <= 0n || skA >= this.q || skB <= 0n || skB >= this.q) {
        throw new Error("Secret key out of prime order bounds");
      }
      const invSkA = modInverse(skA, this.q);
      const rk = (skB * invSkA) % this.q;
      return "0x" + rk.toString(16);
    }

    encryptKey(pkAHex, messageBigInt) {
      if (!this.validatePublicKey(pkAHex)) {
        throw new Error("Invalid public key: failed subgroup validation");
      }
      const pkA = BigInt(pkAHex);
      const m = BigInt(messageBigInt);
      if (m <= 0n || m >= this.p) throw new Error("Message key out of bounds");

      const r = randBigInt(this.q - 1n);
      const c1 = modPow(pkA, r, this.p);
      const gR = modPow(this.g, r, this.p);
      const c2 = (m * gR) % this.p;
      return {
        c1: "0x" + c1.toString(16),
        c2: "0x" + c2.toString(16)
      };
    }

    decryptOriginalKey(c1Hex, c2Hex, skAHex) {
      const c1 = BigInt(c1Hex);
      const c2 = BigInt(c2Hex);
      const skA = BigInt(skAHex);
      const invSkA = modInverse(skA, this.q);
      const gR = modPow(c1, invSkA, this.p);
      const invGr = modInverse(gR, this.p);
      const m = (c2 * invGr) % this.p;
      return "0x" + m.toString(16);
    }

    decryptReEncryptedKey(c1PrimeHex, c2Hex, skBHex) {
      const c1Prime = BigInt(c1PrimeHex);
      const c2 = BigInt(c2Hex);
      const skB = BigInt(skBHex);
      const invSkB = modInverse(skB, this.q);
      const gR = modPow(c1Prime, invSkB, this.p);
      const invGr = modInverse(gR, this.p);
      const m = (c2 * invGr) % this.p;
      return "0x" + m.toString(16);
    }
  }

  class MedBlockCryptoClient {
    constructor() {
      this.bbs98 = new BBS98BrowserEngine();
    }

    async encryptMedicalRecord(inputBytes, pkAHex) {
      const plainBytes = inputBytes instanceof Uint8Array
        ? inputBytes
        : new TextEncoder().encode(String(inputBytes || ""));

      // Sample 256-bit AES DEK within Z_q^*
      let dekBytes = new Uint8Array(32);
      global.crypto.getRandomValues(dekBytes);
      let dekBigInt = BigInt("0x" + bytesToHex(dekBytes));
      while (dekBigInt === 0n || dekBigInt >= this.bbs98.q) {
        global.crypto.getRandomValues(dekBytes);
        dekBigInt = BigInt("0x" + bytesToHex(dekBytes));
      }

      const ivBytes = new Uint8Array(12);
      global.crypto.getRandomValues(ivBytes);

      const cryptoKey = await global.crypto.subtle.importKey(
        "raw",
        dekBytes,
        { name: "AES-GCM" },
        false,
        ["encrypt"]
      );

      // WebCrypto appends the 16-byte authentication tag at the end of ciphertext
      const combinedBuf = await global.crypto.subtle.encrypt(
        { name: "AES-GCM", iv: ivBytes, tagLength: 128 },
        cryptoKey,
        plainBytes
      );
      const combinedBytes = new Uint8Array(combinedBuf);
      const ciphertextBytes = combinedBytes.slice(0, combinedBytes.length - 16);
      const tagBytes = combinedBytes.slice(combinedBytes.length - 16);

      const digestBuf = await global.crypto.subtle.digest("SHA-256", combinedBytes);
      const dataHash = bytesToHex(new Uint8Array(digestBuf));

      const { c1, c2 } = this.bbs98.encryptKey(pkAHex, dekBigInt);

      return {
        ciphertextHex: bytesToHex(ciphertextBytes),
        iv: bytesToHex(ivBytes),
        tag: bytesToHex(tagBytes),
        c1,
        c2,
        dataHash,
        fileSize: plainBytes.length
      };
    }

    async _decryptWithKeyHex(dekHexRaw, ciphertextHex, ivHex, tagHex) {
      let cleanHex = String(dekHexRaw).replace(/^0x/, "");
      while (cleanHex.length < 64) cleanHex = "0" + cleanHex;
      const dekBytes = hexToBytes(cleanHex);
      const ctBytes = hexToBytes(ciphertextHex);
      const ivBytes = hexToBytes(ivHex);
      const tagBytes = hexToBytes(tagHex);

      const combined = new Uint8Array(ctBytes.length + tagBytes.length);
      combined.set(ctBytes, 0);
      combined.set(tagBytes, ctBytes.length);

      const cryptoKey = await global.crypto.subtle.importKey(
        "raw",
        dekBytes,
        { name: "AES-GCM" },
        false,
        ["decrypt"]
      );

      const decryptedBuf = await global.crypto.subtle.decrypt(
        { name: "AES-GCM", iv: ivBytes, tagLength: 128 },
        cryptoKey,
        combined
      );
      return new Uint8Array(decryptedBuf);
    }

    async doctorDecryptRecord(c1PrimeHex, c2Hex, skBHex, ciphertextHex, ivHex, tagHex) {
      const dekHex = this.bbs98.decryptReEncryptedKey(c1PrimeHex, c2Hex, skBHex);
      return this._decryptWithKeyHex(dekHex, ciphertextHex, ivHex, tagHex);
    }

    async patientDecryptRecord(c1Hex, c2Hex, skAHex, ciphertextHex, ivHex, tagHex) {
      const dekHex = this.bbs98.decryptOriginalKey(c1Hex, c2Hex, skAHex);
      return this._decryptWithKeyHex(dekHex, ciphertextHex, ivHex, tagHex);
    }
  }

  global.MedBlockCrypto = {
    BBS98BrowserEngine,
    MedBlockCryptoClient,
    bytesToHex,
    hexToBytes
  };
})(typeof window !== "undefined" ? window : globalThis);
