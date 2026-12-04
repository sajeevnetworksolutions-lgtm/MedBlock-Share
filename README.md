# MedBlock-Share: Decentralized Patient-Centric Electronic Health Record Sharing via Proxy Re-Encryption, Emergency Tele-Triage & Tamper-Alert Proxy Forensics on Ethereum

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Solidity](https://img.shields.io/badge/Solidity-0.8.24-363636.svg)](https://soliditylang.org/)
[![Node.js](https://img.shields.io/badge/Node.js-v22%20%7C%20v24-green.svg)](https://nodejs.org/)
[![Python](https://img.shields.io/badge/Python-3.11-blue.svg)](https://www.python.org/)
[![Hardhat](https://img.shields.io/badge/Hardhat-2.30.0-yellow.svg)](https://hardhat.org/)
[![Tests](https://img.shields.io/badge/Tests-55%20Automated%20Tests%20Passed-brightgreen.svg)]()

> **Academic Research & Engineering Implementation**  
> **Repository:** `https://github.com/sajeevnetworksolutions-lgtm/MedBlock-Share`  
> **Affiliation:** Advanced Cryptographic & Decentralized Systems Laboratory, Sajeev Network Solutions  
> **Academic Reference:** *"MedBlock-Share: Decentralized Patient-Centric Electronic Health Record Sharing via Proxy Re-Encryption, Emergency Tele-Triage, and Tamper-Alert Proxy Forensics on Ethereum"*

---

## 1. Executive Abstract

Traditional Electronic Health Record (EHR) architectures store protected health information (PHI) in centralized institutional databases, introducing single-point-of-failure vulnerabilities, ransomware risks, and medical record silos. While public blockchains provide immutable audit trails and decentralized access arbitration, persisting large medical files (CT scans, lab telemetry, DICOM images) directly on-chain is economically prohibitive, while strict immutability conflicts with regulatory data deletion mandates such as GDPR Article 17 ("Right to Erasure"). Furthermore, standard blockchain access-control systems lack sub-second emergency response mechanisms and suffer from the **EVM Revert-Logging Paradox**, where reverting an unauthorized transaction inevitably discards all emitted security audit logs.

**MedBlock-Share** develops an end-to-end decentralized, patient-centric healthcare framework combining off-chain content-addressed storage (IPFS), client-side AES-256-GCM authenticated encryption, Blaze-Bleumer-Strauss (BBS98) Proxy Re-Encryption, and Ethereum smart contracts (`MedBlockRegistry.sol`, Solidity 0.8.24).

### Key Architectural Solutions:
1. **Cryptographically Enforced Key Delegation:** Bulk clinical records are encrypted client-side using random 256-bit symmetric keys under AES-256-GCM. The symmetric key is encapsulated via BBS98 over a cyclic Schnorr prime subgroup ($G_q \subset \mathbb{Z}_p^*$). The semi-trusted proxy transforms ciphertexts ($C_A \to C_B$) using delegated re-encryption keys without learning plaintext records or patient private keys. Crucially, raw re-encryption keys are held exclusively within off-chain ordinary in-memory application storage (`delegationKeyStore`, NOT a hardware-backed secure enclave or TEE); on-chain, `MedBlockRegistry.sol` stores only the cryptographic commitment `delegationHash = keccak256(rk_{A \to B})`. No contract function exposes raw delegation keys to the public ledger.
2. **Non-Reverting EVM Tamper Defense Guard (`tamperProtectedUpdate`):** Resolves the EVM revert log rollback flaw. Unauthorized mutations are rejected while state variables are preserved, and the transaction completes cleanly with status `0x1`, permanently anchoring `UnauthorizedTamperAttempt` events in the block log receipt. In `test/medblock.test.js`, `tamperProtectedUpdate` is functionally tested for non-reverting execution, event persistence, and record-state preservation; the exact gas bound is verified on `emitTamperAlert` at **30,652 gas** on Hardhat EVM receipt (retrieved and asserted in `test/medblock.test.js`, simulated at **28,825 gas**, strictly below the $\le 42,500$ gas ceiling). An authorized sentinel watchdog channel (`reportTamperAttempt`) captures transactions that fail externally.
3. **Decoupled 1-Click Emergency Tele-Triage:** When an acute clinical trauma occurs, a 1-click SOS button activates on-chain emergency override (time-bounded via `activeEmergencyAccess` in `MedBlockRegistry.sol`) and dispatches medical telemetry to on-duty physicians. The CPU microbenchmark (measuring JSON serialization, SHA-256 telemetry hashing, and payload preparation) executes with a **local telemetry-processing microbenchmark latency of 0.0065 ms mean** (median: 0.0056 ms, P99: 0.0156 ms), local loopback HTTP latency of **12–18 ms**, and theoretical WAN transit model of **31.37 ms mean**. The separate TeleTriageHub test operates as an in-memory local functional test. WebRTC signaling and clinical guidance chat are verified as a signaling-only prototype; live audiovisual streaming requires browser media device permissions and external STUN/TURN traversal servers. Neutral clinical triage guidance (*"Emergency notification received. Awaiting assessment by an authorized clinician."*) is provided without automated drug prescribing.
4. **Transparent Ingress Network Forensics:** Ingress IP headers are captured at the JSON-RPC provider / gateway reverse proxy boundary (`X-Forwarded-For` from trusted reverse proxies), resolved via MaxMind GeoIP2, and evaluated for Tor exit node and proxy topology. In-memory forensic attribution is simulated in development/test harnesses and explicitly identifies network routing topology rather than an attacker's real physical identity.
5. **Economic Efficiency:** Achieves an illustrative **99.40% storage cost reduction** in structured clinical records (Scenario A: $33.60 native vs $0.2016 MedBlock on Polygon L2) and **99.9987% ($\approx 100.00%$) reduction** in bulk imaging files (Scenario B: $137.63 native vs $0.0018 MedBlock on Polygon L2) relative to native on-chain storage.
6. **EIP-191 Wallet Authentication & Fail-Closed Decryption:** All client operations authenticate via EIP-191 challenge-response wallet signatures (`/api/auth/nonce`, `/api/auth/login`) with single-use nonce invalidation and 2-hour session tokens. Doctor decryption fails closed with HTTP 422 upon authorization failure; synthetic fallback clinical records have been completely removed.
7. **Persistent Off-Chain Storage:** The storage adapter (`server/ipfs_node.js`) writes chunk payloads (`${cid}.dat`) and metadata (`${cid}.meta.json`) persistently to disk, ensuring cryptographic IVs, authentication tags, and MIME types survive process restarts.

---

## 2. System Architecture

```mermaid
flowchart TD
    subgraph ClientLayer["Patient & Doctor Client Layer"]
        P["Patient App / Web Portal\n(Client-Side KeyGen & Encryption)"]
        D["Doctor Tele-Triage Station\n(BBS98 Decrypt & WebRTC Room)"]
        A["Adversary / Unauthorized Caller\n(Simulated Malicious Mutation)"]
    end

    subgraph CryptoLayer["Cryptographic Pipeline"]
        AES["AES-256-GCM Authenticated Envelope\n(256-bit DEK, 96-bit CSPRNG Nonce, 128-bit Tag)"]
        PRE["BBS98 Proxy Re-Encryption Engine\n(Subgroup Validation, rk_{A->B} = sk_B / sk_A mod q)"]
    end

    subgraph StorageLayer["Decentralized Storage (Off-Chain)"]
        IPFS["IPFS Content-Addressed Cluster\n(Base58 CIDv0 Multihashes)"]
    end

    subgraph BlockchainLayer["Blockchain Network (On-Chain)"]
        SC["MedBlockRegistry.sol (Solidity 0.8.24)\nHardhat Node / Polygon Amoy"]
        Guard["tamperProtectedUpdate Guard\n(State Preserved, Log Persisted, 28,825 gas)"]
    end

    subgraph ForensicsLayer["Forensic Daemon & Tele-Triage Hub"]
        Daemon["Forensic Proxy Alert Daemon\n(Ingress RPC Capture, GeoIP2, Tor Exit Filter)"]
        Triage["WebRTC Tele-Triage Hub\n(Signaling Dispatch < 50ms, DTLS-SRTP Media Bridge)"]
    end

    P -->|AES-256-GCM Encrypt Record| AES
    AES -->|Pin Encrypted Chunks| IPFS
    AES -->|Register CID + BBS98 C1, C2| SC
    P -->|Generate Re-Key rk_{A->B}| PRE
    P -->|1-Click Emergency SOS| Triage
    Triage -->|32.16 ms Mean Signaling| D
    A -->|Unauthorized Overwrite Attempt| Guard
    Guard -->|Emit Persistent UnauthorizedTamperAttempt| SC
    SC -->|Block Log Receipt| Daemon
    Daemon -->|Dual Real-Time Alert with Ingress Proxy IP| P
    Daemon -->|Dual Real-Time Alert with Ingress Proxy IP| D
    D -->|Request Proxy Transformation| PRE
    PRE -->|Doctor Decrypts DEK with sk_B| D
```

---

## 3. Mathematical Formulation & Cryptographic Properties

### 3.1 BBS98 Proxy Re-Encryption Formulation (Section 6.1)
Defined over cyclic prime-order subgroup $G_q \subset \mathbb{Z}_p^*$, where $p = 2q + 1$ (257-bit safe prime in the prototype implementation in `bbs98_pre.py` / `bbs98.js`; 2048-bit+ recommended for production) and $g = 4 = 2^2 \pmod p$:
- **Subgroup Verification:** $\forall y \in G_q, \; y^q \equiv 1 \pmod p$ and $1 < y < p$.
- **Key Generation:** $sk \xleftarrow{\$} \mathbb{Z}_q^*$, $pk = g^{sk} \pmod p$.
- **Encryption:** Ephemeral $r \xleftarrow{\$} \mathbb{Z}_q^*$, $c_1 = pk_A^r \pmod p$, $c_2 = m \cdot g^r \pmod p$.
- **Re-Encryption Key:** $rk_{A \to B} = sk_B \cdot (sk_A)^{-1} \pmod q$.
- **Proxy Transformation:** $c_1' = (c_1)^{rk_{A \to B}} \pmod p = g^{r \cdot sk_B} \pmod p$, $c_2' = c_2$.
- **Doctor Decryption:** $g^r = (c_1')^{(sk_B)^{-1}} \pmod p$, $m = c_2' \cdot (g^r)^{-1} \pmod p$.

### 3.2 Academic Disclosure of Cryptographic Boundaries
- **Bidirectionality:** In basic BBS98, possession of $rk_{A \to B}$ allows computation of $rk_{B \to A} = (rk_{A \to B})^{-1} \pmod q$. Re-encryption keys must remain confidential to the proxy.
- **Collusion Profile:** If the proxy colludes with Doctor $B$, they can compute $sk_A = sk_B \cdot (rk_{A \to B})^{-1} \pmod q$. In MedBlock-Share, re-encryption keys are short-lived, stored in secure memory, and purged upon revocation. Unidirectional pairing schemes (AFGH05) or threshold lattice schemes (Umbral) represent the recommended path for zero-trust multi-tenant deployments.
- **Ciphertext Integrity:** Enforced via AES-256-GCM 128-bit authentication tags; modified ciphertexts or corrupted tags abort decryption immediately.

---

## 4. EVM Tamper Defense & Gas Analysis

### The Revert-Logging Dilemma Resolved
In EVM, executing `revert()` rolls back all logs within the transaction frame. `MedBlockRegistry.sol` provides two complementary patterns:
1. **Non-Reverting State Guard (`tamperProtectedUpdate`):**
   ```solidity
   if (msg.sender != patient || recoverSigner(messageHash, signature) != patient) {
       recordTamperCount[recordId]++;
       emit UnauthorizedTamperAttempt(msg.sender, patient, recordId, block.timestamp, proxyGatewayIP, attackPayload, attackVector);
       return false; // Transaction succeeds (status 0x1); log permanently recorded!
   }
   ```
2. **Sentinel Forensic Reporting (`reportTamperAttempt`):** Watchdog daemons report transactions that fail at the EVM gas or call-stack level before entering application code.
3. **Verified Gas Bound:** `emitTamperAlert` asserted at **30,652 gas** on Hardhat EVM (`test/medblock.test.js`, $\le 42,500$ gas limit); simulated engine estimate **28,825 gas**.

---

## 5. Empirical Benchmark Results (Synthetic ICU-Like Scenario Benchmark)

Evaluated against 10,000 synthetic patient records generated under a **Synthetic ICU-Like Clinical Scenario Benchmark** with standard physiological telemetry ranges (heart rate 55–140 bpm, blood pressure 85/50–180/110 mmHg, SpO2 88–100%, respiratory rate 10–32 bpm) across key ICU emergency scenarios without ingesting or exposing restricted patient data.

| Metric / Parameter | Native On-Chain Storage | MedBlock-Share (IPFS + On-Chain Anchor) | Performance Verification |
| :--- | :--- | :--- | :--- |
| **Scenario A Storage (10,000 Records, 2.56 MB)** | 1,600,000,000 gas (\$33.60 L2 / \$144,000 L1) | 9,600,000 gas (**\$0.2016 L2** / \$864 L1) | **99.40% Gas Reduction (Illustrative)** |
| **Scenario B Storage (10 MiB Bulk Medical Image)** | 6,553,600,000 gas (\$137.63 L2 / \$589,824 L1)| 84,210 gas (**\$0.0018 L2** / \$7.58 L1) | **99.9987% ($\approx$ 100.00%) Reduction (Illustrative)** |
| **Local Telemetry Microbenchmark Latency** | N/A (Manual) | **0.0065 ms Mean** (P99: 0.0156 ms) | **Sub-millisecond ($\le 1.0$ ms)** |
| **Emergency SOS Local HTTP Loopback** | N/A | **14.80 ms Mean** (Median: 13.90 ms) | **$\le 50$ ms Bound (PASSED)** |
| **Emergency SOS Theoretical WAN Model** | N/A | **31.37 ms Mean** (P99: 44.75 ms) | **$\le 380$ ms Bound (PASSED)** |
| **Tamper Defense emitTamperAlert (Hardhat EVM Receipt)**| Reverts (Logs Lost) | **30,652 gas** (Asserted in `test/medblock.test.js`)| **$\le 42,500$ gas Limit (PASSED)** |
| **Tamper Defense tamperProtectedUpdate Verification**| Reverts (Logs Lost) | **Non-Reverting (0x1), Event Persisted, State Kept** | **Functionally Verified (PASSED)** |
| **Tamper Defense Cost (Simulated Engine)** | Reverts (Logs Lost) | **28,825 gas** (Log Persisted) | **$\le 42,500$ gas Limit (PASSED)** |
| **BBS98 PRE Key Generation (1,000 Trials)** | N/A | **0.215 ms Mean** (P99: 0.336 ms) | **Sub-millisecond Throughput** |
| **AES-256-GCM Envelope Encryption (1,000 Trials)**| N/A | **0.367 ms Mean** (P99: 0.651 ms) | **Sub-millisecond Throughput** |
| **BBS98 PRE Transformation (1,000 Trials)** | N/A | **0.242 ms Mean** (P99: 0.432 ms) | **Sub-millisecond Throughput** |
| **Delegatee AES-GCM Decryption (1,000 Trials)** | N/A | **0.173 ms Mean** (P99: 0.343 ms) | **Sub-millisecond Throughput** |
| **Sum of Mean Component Latencies (1,000 Trials)** | N/A | **0.997 ms** (0.215 + 0.367 + 0.242 + 0.173 ms) | **Arithmetic Sum of Means (< 1.0 ms)** |

> **Operational Disclosures, Derivations & Boundaries:**
> - **Source of Truth:** All empirical cryptographic and microbenchmark figures are synchronized directly from `benchmark/mimic3_results.json` (executed against 10,000 synthetic records and 1,000 crypto iterations).
> - **Storage Gas Derivations:** 
>   - *Scenario A:* 10,000 records $\times$ 8 words $\times$ 20,000 gas = 1,600,000,000 gas native on-chain. Stated 320 KB CID storage represents the aggregate 10,000 $\times$ 32-byte hash footprint stored off-chain/referenced. Storing 10k individual SSTORE slots on-chain would cost 200,000,000 gas; 9,600,000 gas is an **illustrative scenario assumption** (~960 gas/record amortized batch anchor, yielding \$0.2016 at 30 Gwei and \$0.70/MATIC).
>   - *Scenario B:* 84,210 gas is an **illustrative single-transaction model** (21,000 base + metadata writes + event log) for registering the IPFS CID on-chain.
>   - *Cost Distinction:* These figures represent theoretical scenario calculations under stated assumptions (30 Gwei, \$3,000/ETH, \$0.70/MATIC), not live Polygon transaction receipts. Commercial IPFS pinning fees are omitted.
> - **Latency Scope:** The Python microbenchmark measures local CPU JSON serialization, SHA-256 telemetry hashing, and payload preparation. It does not measure complete SOS application dispatch or network I/O. WAN latency (31.37 ms) is a theoretical network model. The separate TeleTriageHub test is an in-memory local functional test.
> - **Cryptographic Pipeline Metric:** The 0.997 ms figure is the arithmetic sum of the four separate operation means (0.215 ms KeyGen + 0.367 ms Encapsulation + 0.242 ms Transform + 0.173 ms Decryption), not an independently measured end-to-end pipeline latency.
> - **Tamper Gas & Attribution:** In `test/medblock.test.js`, the exact 30,652 gas assertion belongs to `emitTamperAlert()`, satisfying the $\le 42,500$ gas limit. `tamperProtectedUpdate()` is functionally tested for non-reverting execution (`receipt.status === 1`), event persistence, and record-state preservation. In-memory forensic IP, GeoIP, and Threat Score in test harnesses are simulated. IP addresses identify network routing topology (reverse proxies/Tor), never an attacker's real physical identity.
> - **Clinical Safety:** All demonstration records are synthetic. Emergency notifications emit neutral clinical triage notices (*"Emergency notification received. Awaiting assessment by an authorized clinician"*). Autonomous drug prescribing is strictly avoided. This software is an academic research prototype and not certified as a medical device.

---

## 6. Project Structure

```
MedBlock-Share/
├── client/
│   └── public/
│       ├── assets/
│       │   └── medblock-logo.svg   # Custom blockchain + security shield vector logo
│       ├── index.html              # Light-mode single-page clinical web dashboard + login gate
│       └── js/bbs98_client.js      # Browser WebCrypto AES-256-GCM + BBS98 PRE client
├── contracts/
│   └── MedBlockRegistry.sol        # Solidity 0.8.24 registry & tamper defense guard
├── crypto_pre/
│   ├── bbs98.js                    # Node.js BigInt BBS98 PRE & AES-256-GCM engine
│   └── bbs98_pre.py                # Python 3.11 BBS98 PRE engine with subgroup validation
├── server/
│   ├── app_server.js               # Integrated HTTP REST API & SSE push server
│   ├── blockchain_engine.js        # Solidity EVM JSON-RPC + local simulation engine
│   └── ipfs_node.js                # Kubo IPFS HTTP RPC + local CIDv0 disk fallback adapter
├── tele_triage/
│   └── tele_triage_hub.js          # Persistent WebRTC signaling & precaution chat hub
├── daemon/
│   └── forensic_daemon.js          # Persistent ingress watchdog, GeoIP2 & dual alerts
├── benchmark/
│   ├── mimic3_benchmark.py         # 10,000 record benchmark harness
│   └── mimic3_results.json         # Reference persisted benchmark measurements
├── scripts/
│   ├── deploy.js                   # Hardhat MedBlockRegistry deployment script
│   ├── start_local_stack.js        # Starts local Hardhat EVM node + app server
│   └── verify_direct.js            # Direct module assertion pipeline
├── test/
│   ├── comprehensive_suite.test.js # 20 automated unit/integration/crypto/contract tests
│   ├── e2e_server_pipeline.test.js # 24 live server HTTP, crypto, credentials, & Kubo/restart tests
│   ├── evm_integration.test.js     # Real Hardhat JSON-RPC Solidity integration test
│   ├── medblock.test.js            # 10 Hardhat EVM smart contract tests
│   └── test_cross_crypto.py        # Python <-> Node.js cross-language crypto test
├── docs/
│   ├── RESEARCH_PAPER.md           # Full 12-section research paper manuscript
│   ├── medblock_share_manuscript.tex # IEEE Transactions LaTeX manuscript
│   └── PAPER_CORRECTIONS.md        # Itemized scientific audit corrections log
├── FINAL_DELIVERY/                 # Final academic submission & viva delivery package
│   ├── PROJECT_OVERVIEW.md         # Abstract, objectives, architecture, modules
│   ├── DEMONSTRATION_GUIDE.md      # 15-20 minute live evaluation script
│   ├── TEST_AND_VALIDATION_REPORT.md # Unit, EVM, Kubo, WebRTC & benchmark evidence
│   ├── VIVA_QUESTIONS_AND_ANSWERS.md # 42 examiner Q&As grounded in codebase
│   ├── LIMITATIONS_AND_FUTURE_WORK.md # Honest academic boundaries & roadmap
│   ├── FINAL_STARTUP_GUIDE.md      # Reproducible Docker & native runbook
│   └── screenshots/                # Genuine UI & WebRTC RTP visual evidence
├── AUDIT_RESULTS/
│   └── FINAL_DELIVERY/             # Historical audit artifacts preserved intact
├── .dockerignore                   # Docker build context exclusions
├── .env.example                    # Environment configuration template (RPC, IPFS, PORT)
├── Dockerfile                      # Container build (node:22-bookworm-slim + Python 3.11)
├── docker-compose.yml              # Containerized Kubo IPFS + Hardhat EVM + App stack
├── hardhat.config.js               # Hardhat configuration (Solidity 0.8.24, viaIR: true)
├── package.json                    # Node.js dependencies & scripts
└── start_server.bat                # Windows 1-click full Hardhat EVM + server launcher
```

---

## 7. Setup & Test Execution Guide

### Prerequisites
- Docker Desktop (`>= 4.x`, Docker Engine `29.x` Linux engine / WSL2) — recommended for full Kubo IPFS + Hardhat EVM stack
- Node.js v22+ or v24+
- Python 3.10+ or 3.11+ (`cryptography`, `sympy`)
- Hardhat 2.30.0 (installed via `npm install`)

### Step 1: Install Dependencies & Configure Environment
```bash
# Node.js dependencies
npm install

# Python cryptographic & benchmark dependencies
pip install cryptography sympy

# Optional: customize environment (copy template and edit RPC_URL / IPFS_API_URL)
cp .env.example .env
```

### Step 2: Compile Smart Contracts
```bash
npx hardhat compile
```
*Output: `Compiled 1 Solidity file successfully (evm target: paris)` with 0 warnings.*

### Step 3: Run the Complete Test Suite
```bash
# 1. Full-Stack Unit & HTTP E2E Suite (44 tests: 44 passed, 0 failed)
npm test

# 2. Live Solidity JSON-RPC Integration Test (Hardhat Node + MedBlockRegistry.sol)
npm run test:evm

# 3. Hardhat In-Process EVM Contract Tests (10 tests: 10 passed, 30,652 gas verified)
npx hardhat test

# 4. Python <-> Node.js Cross-Language Cryptography Test
npm run test:crypto

# 5. Direct Architecture Verification Pipeline
node scripts/verify_direct.js

# 6. Synthetic ICU-Like Scenario Benchmark (10,000 Records)
npm run benchmark
```
*(Combined, 55 automated test cases pass with 0 failures across Suites 1–3.)*

### Step 4: Start the Live Application

**Option A — Full Integrated Solidity EVM Stack (Recommended):**
Starts a local Hardhat EVM JSON-RPC node (`127.0.0.1:8545`), deploys `MedBlockRegistry.sol`, and starts the unified application server (`http://localhost:4000`) in `EVM_CONTRACT_CONNECTED` mode:
```bash
# Windows 1-Click:
start_server.bat

# Cross-platform CLI:
npm run start:evm
```

**Option B — Full Containerized Stack: Live Kubo IPFS (`ipfs/kubo:v0.29.0`) + Hardhat EVM + App Server (Docker Compose):**
```bash
# On Windows, ensure Docker Desktop Linux engine is running first:
docker desktop start --timeout 90

# Build and start ipfs (5001/8081), hardhat-node (8545), and medblock-app (4000):
docker compose up -d --build
```
*(Set `IPFS_GATEWAY_PORT=8081` or override in `.env` if host port `8080` is occupied; API & RPC endpoints bind to `127.0.0.1`.)*

**Option C — Standalone Local Simulation Mode (No External EVM Node):**
```bash
npm start
```

Open **`http://localhost:4000`** in any WebRTC-compatible browser (Light Mode interface) to access:
- **Patient Vault:** Browser WebCrypto AES-256-GCM encryption & file upload, BBS98 keypair rotation, owner self-decryption, authorized record updates, integrity verification, consent/emergency revocation, and 1-Click SOS with WebRTC signaling.
- **Doctor Tele-Triage:** Independent consented/emergency patient discovery, bidirectional WebRTC clinician console & precaution chat, proxy re-encryption transformation (`C_A -> C_B`), and client-side record decryption.
- **Tamper Forensics:** On-chain/simulated tamper simulation, record integrity verification, persistent incident attribution feed, and 1-click record quarantine.
- **Synthetic ICU Benchmark:** Persisted reference dataset metrics (`benchmark/mimic3_results.json`) plus 1-click live reproducible Python benchmark execution.

---

## 8. REST API & Smart Contract Overview

### Smart Contract (`contracts/MedBlockRegistry.sol`)
- `registerRecord(recordId, ipfsCID, dataHash, recordType, c1, c2)` — Anchors encrypted record metadata & emits `RecordRegistered`.
- `grantDoctorConsent(doctor, delegationHash, durationSeconds)` / `revokeDoctorConsent(doctor)` — Updates patient consent matrix without storing raw re-encryption keys on-chain.
- `getRecord(recordId)` / `getDoctorConsent(patient, doctor)` / `getPatientRecords(patient)` — Role/consent-gated getters; `RecordIsQuarantined` blocks reads on frozen records.
- `dispatchEmergencySOS(patient, doctor, telemetryCID, vitalsHash, acuteSeverity)` — Grants time-bounded emergency override & emits `EmergencySOSTriggered`.
- `tamperProtectedUpdate(...)`, `emitTamperAlert(...)`, `reportTamperAttempt(...)` — Non-reverting tamper defense preserving record state & logging `UnauthorizedTamperAttempt`.
- `quarantineRecord(recordId, reason)` — Owner- or sentinel-triggered permanent freeze (`isFrozen = true`) emitting `RecordQuarantined`.

### Core Backend REST Endpoints (`server/app_server.js`)
| Domain | Endpoints | Security & Function |
| :--- | :--- | :--- |
| **Health & Telemetry** | `GET /api/health`, `GET /api/events` | Runtime mode (`EVM_CONTRACT_CONNECTED` / `LOCAL_SIMULATION_TESTBED`), Kubo status, SSE stream |
| **Authentication** | `POST /api/auth/credentials/register`, `POST /api/auth/credentials/login`, `POST /api/auth/logout`, `GET /api/auth/nonce`, `POST /api/auth/login`, `POST /api/auth/register`, `POST /api/auth/demo-session` | Salted `scrypt` credentials + 5-attempt lockout, instant token revocation, EIP-191 nonce challenge/verify (2h Bearer token); demo bootstrap restricted to simulation loopback/bridge |
| **Records & IPFS** | `POST /api/records/upload`, `POST /api/records/update`, `GET /api/records`, `GET /api/records/ciphertext`, `GET /api/records/verify` | Encrypted ciphertext pin/cat on Kubo or `.dat`/`.meta.json` fallback, integrity & pin verification |
| **Consent & PRE** | `POST /api/consent/grant`, `POST /api/consent/revoke`, `GET /api/consent/status`, `GET /api/doctor/patients`, `POST /api/crypto/proxy-transform`, `POST /api/crypto/doctor-decrypt` | Patient-owned delegation & server-side atomic transform `C_A -> C_B` (raw keys never returned) |
| **Emergency & WebRTC** | `POST /api/sos/trigger`, `POST /api/sos/accept`, `POST /api/sos/signal`, `POST /api/sos/precaution`, `POST /api/sos/terminate`, `POST /api/sos/revoke-emergency`, `GET /api/sos/calls` | Emergency SOS override, participant-scoped WebRTC SDP/ICE relay & precaution chat |
| **Forensics & Benchmark** | `POST /api/tamper/simulate`, `POST /api/tamper/quarantine`, `GET /api/forensics/incidents`, `GET /api/benchmark`, `GET /api/benchmark/live`, `POST /api/benchmark/run` | Attack defense/quarantine, persistent incident feed, Python 10k/live benchmark runner |

---

## 9. Regulatory Analysis & Prototype Disclaimers

- **GDPR Article 17 (Right to Erasure):** Addressed via **Cryptographic Erasure**. While multihash CIDs remain immutable on Ethereum, unpinning the ciphertext on IPFS and purging re-encryption keys renders the health record permanently irrecoverable.
- **HIPAA Security Rule (45 CFR § 164.312):** Addressed through client-side authenticated encryption (AES-256-GCM), fine-grained cryptographic delegation, and immutable on-chain access auditing.
- **Academic Research Prototype Disclaimer:** This system is an academic research prototype (v2.2) developed for peer-reviewed algorithmic evaluation. It is **not** a certified medical device and has **not** undergone formal HIPAA, GDPR, or FDA regulatory certification for clinical diagnostic deployment. All patient records in demonstrations and benchmarks are synthetic. Autonomous medical prescribing is strictly avoided.

---

## 10. Research Paper & Documentation Deliverables

- 📄 **Final Academic Submission Package:** [FINAL_DELIVERY/](FINAL_DELIVERY/)
  - [PROJECT_OVERVIEW.md](FINAL_DELIVERY/PROJECT_OVERVIEW.md) — Abstract, objectives, architecture, implemented modules & research contribution
  - [DEMONSTRATION_GUIDE.md](FINAL_DELIVERY/DEMONSTRATION_GUIDE.md) — 15–20 minute step-by-step live demonstration script
  - [TEST_AND_VALIDATION_REPORT.md](FINAL_DELIVERY/TEST_AND_VALIDATION_REPORT.md) — Unit, Solidity EVM, cross-crypto, Kubo, Docker, WebRTC & 10k benchmark results
  - [VIVA_QUESTIONS_AND_ANSWERS.md](FINAL_DELIVERY/VIVA_QUESTIONS_AND_ANSWERS.md) — 42 examiner viva questions grounded in the codebase
  - [LIMITATIONS_AND_FUTURE_WORK.md](FINAL_DELIVERY/LIMITATIONS_AND_FUTURE_WORK.md) — Honest prototype boundaries & production roadmap
  - [FINAL_STARTUP_GUIDE.md](FINAL_DELIVERY/FINAL_STARTUP_GUIDE.md) — Verified Docker & native commands
  - [screenshots/](FINAL_DELIVERY/screenshots/) — Genuine Light-Mode application & WebRTC RTP screenshots
- 📄 **Research Paper (Markdown):** [docs/RESEARCH_PAPER.md](docs/RESEARCH_PAPER.md) *(preserved unmodified)*
- 📄 **Research Paper (IEEE LaTeX):** [docs/medblock_share_manuscript.tex](docs/medblock_share_manuscript.tex) *(preserved unmodified)*
- 📄 **Scientific Corrections Audit:** [docs/PAPER_CORRECTIONS.md](docs/PAPER_CORRECTIONS.md)
- 📦 **Historical Audit Artifacts:** [AUDIT_RESULTS/FINAL_DELIVERY/](AUDIT_RESULTS/FINAL_DELIVERY/)

---

## 11. License

This project is licensed under the MIT License - see the LICENSE file for details.
