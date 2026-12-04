# MedBlock-Share: Project Overview

**MedBlock-Share** (`v2.2.0`) is an academic research prototype implementing decentralized, patient-centric Electronic Health Record (EHR) sharing, cryptographic consent delegation, acute emergency tele-triage signaling, and smart-contract tamper forensics on Ethereum and IPFS.

---

## 1. Problem Statement

Conventional Electronic Health Record (EHR) deployments face four structural problems:
1. **Centralized Silos & Breach Blast Radius**: Institutional hospital databases act as single points of failure for ransomware, insider tampering, and fragmented cross-hospital care.
2. **On-Chain Cost & GDPR Erasure Conflict**: Storing raw clinical files (DICOM studies, telemetry JSON, discharge PDFs) directly on Ethereum is prohibitively expensive (`20,000 gas` per 32-byte `SSTORE` slot), while permanent on-chain plaintext conflicts with data erasure mandates such as GDPR Article 17.
3. **EVM Revert-Logging Paradox**: Standard Solidity modifiers execute `revert()` when an unauthorized write occurs—discarding every `emit` security event in that transaction frame and erasing on-chain attacker evidence.
4. **Slow Emergency Triage Handover**: Acute conditions (e.g., STEMI, hypoxic collapse) require immediate, time-bounded clinician record access and live tele-triage signaling without manual administrative forms.

---

## 2. Core Objectives

1. **Client-Side Hybrid Encryption & Content-Addressed Storage**: Encrypt EHR payloads inside the client browser using `WebCrypto` AES-256-GCM before transmission, encapsulate Data Encryption Keys (DEKs) with Blaze-Bleumer-Strauss (BBS98) Proxy Re-Encryption, pin encrypted chunks on Kubo IPFS (`Qm...` CIDv0), and anchor metadata commitments on-chain.
2. **Patient-Sovereign Cryptographic Delegation & Revocation**: Enforce consent matrices on Ethereum (`MedBlockRegistry.sol`) while keeping raw re-encryption keys off-chain in `delegationKeyStore` and storing only `keccak256(rk_{A->B})` (`delegationHash`) on-chain.
3. **1-Click Emergency SOS & WebRTC Tele-Triage**: Trigger a time-bounded smart-contract emergency override (`dispatchEmergencySOS`), broadcast Server-Sent Events (SSE) telemetry, exchange WebRTC SDP/ICE signaling over participant-scoped REST endpoints, and stream peer-to-peer A/V and DTLS DataChannel/precaution guidance.
4. **Non-Reverting Tamper Defense Guard (`tamperProtectedUpdate`)**: Reject unauthorized record overwrites without calling `revert()`, preserving record state while committing an on-chain `UnauthorizedTamperAttempt` event receipt (`emitTamperAlert` asserted at `30,652 gas <= 42,500 gas`).
5. **Ingress Proxy Forensics & Defensive Quarantine**: Correlate on-chain tamper events with gateway ingress headers (`X-Forwarded-For` from trusted proxies), classified proxy/Tor exit metadata, dual patient/doctor alerts, and owner/sentinel-initiated record freeze (`quarantineRecord` -> HTTP `423`).

---

## 3. System Architecture & Technology Stack

| Architectural Tier | Components & Files | Technology Stack |
| :--- | :--- | :--- |
| **Client UI & Browser Crypto** | [client/public/index.html](../client/public/index.html), [client/public/assets/medblock-logo.svg](../client/public/assets/medblock-logo.svg), [client/public/js/bbs98_client.js](../client/public/js/bbs98_client.js) | Single-page Light-Mode UI + custom brand SVG logo + Lock/Login gate, Browser WebCrypto (`AES-GCM`), BigInt BBS98 PRE, `RTCPeerConnection` + `getStats()` |
| **Smart Contracts** | [contracts/MedBlockRegistry.sol](../contracts/MedBlockRegistry.sol), [hardhat.config.js](../hardhat.config.js) | Solidity `0.8.24` (`viaIR: true`, `paris` EVM), Hardhat `2.30.0`, Ethers.js `v6` |
| **Application & Security Backend** | [server/app_server.js](../server/app_server.js), [server/blockchain_engine.js](../server/blockchain_engine.js) | Node.js `v22`/`v24` HTTP/SSE server, EIP-191 challenge-response auth (`ethers.verifyMessage`), dual JSON-RPC + local simulation engine |
| **Decentralized Storage Adapter** | [server/ipfs_node.js](../server/ipfs_node.js) | Kubo `v0.29.0` HTTP RPC (`/api/v0/add?pin=true`, `/cat`, `/pin/ls`), Base58 CIDv0 SHA-256 multihash, persistent `.dat`/`.meta.json` disk fallback |
| **Cross-Language PRE Libraries** | [crypto_pre/bbs98.js](../crypto_pre/bbs98.js), [crypto_pre/bbs98_pre.py](../crypto_pre/bbs98_pre.py) | Prime-order subgroup $G_q \subset \mathbb{Z}_p^*$ (`p = 2q + 1`, 257-bit prototype safe prime), Python `cryptography` AESGCM + HKDF |
| **Forensic Daemon & Tele-Triage** | [daemon/forensic_daemon.js](../daemon/forensic_daemon.js), [tele_triage/tele_triage_hub.js](../tele_triage/tele_triage_hub.js) | Persistent incident/call JSON stores, ingress IP correlation, SSE real-time push, WebRTC SDP/ICE relay |
| **Benchmark Harness** | [benchmark/mimic3_benchmark.py](../benchmark/mimic3_benchmark.py), [benchmark/mimic3_results.json](../benchmark/mimic3_results.json) | Python `3.11.2` synthetic 10,000-record ICU scenario evaluator & theoretical L1/L2 gas modeler |
| **Container Infrastructure** | [Dockerfile](../Dockerfile), [docker-compose.yml](../docker-compose.yml) | Multi-service orchestration (`medblock-ipfs`, `medblock-hardhat-evm`, `medblock-share-server`) |

---

## 4. Major Implemented Modules & End-to-End Workflows

1. **Identity, Credentials & Session Security (`/api/auth/*`)**: Every initial visit opens the **Security & Credential Access** gate supporting salted `crypto.scryptSync` username/password registration & login (`/api/auth/credentials/register`, `/api/auth/credentials/login`) with 5-attempt brute-force lockout (`429`), EIP-191 single-use nonce signatures (`GET /api/auth/nonce` -> `POST /api/auth/login`), and immediate Bearer token revocation + DOM clearing via the top-bar **Lock** button (`POST /api/auth/logout`); restricted simulation demo access (`POST /api/auth/demo-session`) is strictly disabled in production.
2. **Patient Vault & Hybrid Encryption**: Browser generates a 256-bit DEK and 96-bit IV, encrypts the medical payload via `AES-256-GCM`, encapsulates the DEK under `pk_A` via BBS98 (`(c1, c2)`), uploads ciphertext to `POST /api/records/upload` (pinned in Kubo IPFS), and anchors `{recordId, ipfsCID, dataHash, recordType, c1, c2}` in `MedBlockRegistry.sol`.
3. **Consent Grant & Revocation**: Patient computes `rk_{A->B} = (sk_B * sk_A^{-1}) mod q` and submits it to `POST /api/consent/grant`. Raw `rk_{A->B}` stays strictly in off-chain `delegationKeyStore`; `MedBlockRegistry.sol` records only `keccak256(rk_{A->B})` (`delegationHash`) and authorization flags. `POST /api/consent/revoke` wipes `delegationKeyStore` and revokes on-chain consent immediately.
4. **Proxy Re-Encryption & Authorized Decryption**: Authenticated doctor discovers consented/emergency records via `GET /api/doctor/patients`, triggers `POST /api/crypto/proxy-transform` (verifying caller identity === target doctor and active consent/emergency access -> returns `(c1', c2)`), fetches encrypted ciphertext via `GET /api/records/ciphertext`, and recovers the DEK client-side using `sk_B` (or via simulation helper `/api/crypto/doctor-decrypt` for Dr. Bob). Unauthorized requests fail closed (`403` / `422` / `423`).
5. **1-Click Emergency SOS & WebRTC Tele-Triage**: Clicking **TRIGGER EMERGENCY SOS** posts vitals to `POST /api/sos/trigger`, activates a time-bounded emergency override, emits `EmergencySOSTriggered`, and opens a WebRTC signaling room. Patient and Doctor browsers exchange SDP Offer/Answer and ICE candidates via `POST /api/sos/signal` + `/api/events` SSE, negotiate `RTCPeerConnection` audio/video + DTLS DataChannel, exchange clinician precaution messages (`POST /api/sos/precaution`), and cleanly release sessions via `POST /api/sos/terminate` or `POST /api/sos/revoke-emergency`.
6. **Non-Reverting Tamper Forensics & Record Quarantine**: `tamperProtectedUpdate` validates `msg.sender == patient` and recovered ECDSA signer. Mismatches preserve all record fields, increment `recordTamperCount`, emit `UnauthorizedTamperAttempt`, return `false` with transaction status `0x1`, trigger `ForensicAlertDaemon` dual alerts (`data/forensic_incidents.json`), and allow patient/sentinel quarantine via `quarantineRecord` (HTTP `423`).

---

## 5. Primary Research Contribution

MedBlock-Share demonstrates that an off-chain AES-256-GCM + BBS98 PRE + content-addressed IPFS architecture coupled with a **non-reverting Solidity tamper defense guard** resolves both storage-scaling/GDPR tensions and the EVM revert-logging paradox within strict gas bounds (`30,652 gas <= 42,500 gas` on `emitTamperAlert`), while uniting sub-millisecond local telemetry/cryptographic latency with browser WebRTC tele-triage signaling.
