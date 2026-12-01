# MedBlock-Share: Comprehensive Application Setup & Demonstration Guide

**Document:** `AUDIT_RESULTS/FINAL_DELIVERY/APPLICATION_SETUP.md`  
**Date:** November 25, 2026  
**Engineering Entity:** Sajeev Network Solutions Engineering  
**Version:** Academic Research Prototype v2.2  

---

## 1. System Requirements & Prerequisites

MedBlock-Share runs seamlessly across Windows, macOS, and Linux operating systems.

### Minimum Software Requirements:
- **Node.js:** v18.0.0 or higher (v24.13.1 verified)
- **NPM:** v9.0.0 or higher (v11.2.0 verified)
- **Python:** v3.10 or higher (v3.11.2 verified)
- **Git:** v2.30 or higher
- **Web Browser:** Modern WebRTC-compliant browser (Google Chrome, Mozilla Firefox, Brave, Microsoft Edge)

### Python Virtual Environment Dependencies:
- `cryptography`
- `sympy`
- `fastapi`
- `uvicorn`

---

## 2. Step-by-Step Installation

### Step 1: Clone Repository
```bash
git clone https://github.com/sajeevnetworksolutions-lgtm/MedBlock-Share.git
cd MedBlock-Share
```

### Step 2: Install Node.js Dependencies
```bash
npm install
```

### Step 3: Install Python Cryptographic Dependencies
```bash
pip install cryptography sympy fastapi uvicorn
```

---

### Step 4: Compile Smart Contracts
```bash
npx hardhat compile
```
*Expected Result:* `Compiled 1 Solidity file successfully (evm target: paris)` with 0 warnings.

---

## 3. Automated Verification & Testing

Before launching the server, verify the integrity of all subsystems using the built-in test runners:

### Test Command 1: Full-Stack Automated Suite (43 Tests)
```bash
npm test
# Or: node --test test/comprehensive_suite.test.js test/e2e_server_pipeline.test.js
```
*Expected Result:* `43 passed, 0 failed` across 20 unit/integration tests and 23 live HTTP server tests (including wallet signature auth, browser-client WebCrypto + BBS98 interop, doctor discovery, record integrity verification, emergency override revocation, Kubo IPFS RPC adapter + strict failure tests, persistent forensic/tele-triage recovery, and fail-closed decryption).

### Test Command 2: Live Hardhat EVM JSON-RPC Integration Test (1 Test)
```bash
npm run test:evm
```
*Expected Result:* Spawns a real Hardhat JSON-RPC node, deploys `MedBlockRegistry.sol`, executes real Solidity transactions (`registerRecord`, `grantDoctorConsent`, non-reverting `tamperProtectedUpdate`, `quarantineRecord`, `dispatchEmergencySOS`, `revokeDoctorConsent`), verifies on-chain state & re-attachment, `1 passed, 0 failed`.

### Test Command 3: Hardhat In-Process Smart Contract Tests (10 Tests)
```bash
npx hardhat test
```
*Expected Result:* `10 passing` on local Hardhat EVM node, validating non-reverting tamper defense, `emitTamperAlert` receipt gas = `30,652`, raw key non-exposure, and emergency SOS authorization.
*(Combined across Commands 1–3, **54** automated test cases pass with 0 failures).*

### Test Command 3: Python <-> Node.js Cross-Language Crypto Interoperability
```bash
python test/test_cross_crypto.py
```
*Expected Result:* Subgroup checks pass, Python-encrypted ciphertext decrypted by JS, JS-encrypted ciphertext decrypted by Python, tampered tag rejected.

### Test Command 4: End-to-End Direct System Pipeline (Assertion Suite)
```bash
node scripts/verify_direct.js
```
*Expected Result:* 11 asserted operations pass (`[PASS]` for KeyGen, AES-GCM Encrypt, Simulated IPFS, On-Chain Register, PRE, Decrypt, Emergency SOS dispatch, Unauthorized Access rejection, Tamper Guard defense).

### Test Command 5: Python BBS98 Cryptographic Engine Self-Test
```bash
python crypto_pre/bbs98_pre.py
```
*Expected Result:* 5/5 self-tests pass (`Subgroup Check`, `Modular Key Inversion`, `Envelope Encrypt`, `PRE Transform`, `Tag Tamper Rejection`).

### Test Command 6: Synthetic ICU Scenario Benchmark Execution
```bash
python benchmark/mimic3_benchmark.py
```
*Expected Result:* Evaluates 10,000 synthetic ICU records, 1,000 PRE crypto trials, verifies 99.40% gas savings, outputs results to `benchmark/mimic3_results.json`.

---

## 4. Application Startup & Demonstration

### Option A: Full Integrated Stack with Live Hardhat EVM & Solidity Contract (Recommended)
Copy `.env.example` to `.env` if you wish to customize ports/RPC/Kubo IPFS settings.

#### On Windows:
Double-click `start_server.bat` or run:
```cmd
start_server.bat
```

#### Cross-Platform Integrated CLI:
```bash
npm run start:evm
```
Starts a local Hardhat JSON-RPC node (`http://127.0.0.1:8545`), deploys `MedBlockRegistry.sol`, syncs persisted records, and boots `server/app_server.js` (`http://127.0.0.1:4000`) in `EVM_CONTRACT_CONNECTED` mode.

### Option B: Docker Compose (Live Kubo IPFS + Hardhat EVM + Server)
```bash
docker compose up -d
```

### Option C: Standalone Local Simulation Mode
```bash
npm start
```

### Server Output (Option A / Integrated Mode):
```text
================================================================
 MedBlock-Share Full-Stack System Operational!
================================================================
 [*] Server URL:              http://127.0.0.1:4000
 [*] Execution Mode:          EVM_CONTRACT_CONNECTED (0x5FbDB2315678afecb367f032d93F642f64180aa3)
 [*] Storage Backend:         LOCAL_CONTENT_ADDRESSED_FALLBACK
 [*] SSE Event Stream:        http://127.0.0.1:4000/api/events
 [*] Health Diagnostics:      http://127.0.0.1:4000/api/health
 [*] Synthetic ICU Bench:     http://127.0.0.1:4000/api/benchmark
================================================================
```

---

## 5. Walkthrough of Web Client Demonstration

Open your web browser and navigate to:
```
http://localhost:4000
```

The unified single-page interface provides three primary operational consoles:

### A. Patient Portal
1. **Identity & Key Management:**
   - Displays patient wallet address (`0x70997970...`) and generates a 2048-bit BBS98 public key.
2. **Medical Record Encryption & IPFS Upload:**
   - Select or enter a realistic synthetic patient record (e.g., diagnosis: *"Acute Coronary Syndrome - STEMI"*, medications, lab panels).
   - Click **"Encrypt & Register Record"**.
   - The client generates a random 256-bit symmetric key, encrypts the record via AES-256-GCM, uploads the payload to IPFS (generating multihash CID), and anchors the metadata on the smart contract.
3. **Consent Delegation:**
   - Enter the verified doctor address (`0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC`).
   - Click **"Grant Access via BBS98 PRE"**.
   - The client computes the modular re-encryption key $rk_{A \to B} = sk_B / sk_A \pmod q$ and delegates access.
4. **1-Click Emergency SOS:**
   - In trauma mode, click the prominent red **"EMERGENCY SOS"** button.
   - Activates `emergencyOverrideAccess` on-chain and dispatches sub-50 ms alerts to the Tele-Triage Hub.

### B. Doctor Portal
1. **Delegated Record Retrieval:**
   - View records delegated by patients.
   - Click **"Decrypt Delegated Record"**.
   - The re-encryption proxy transforms $c_1 \to c_1'$ without seeing the plaintext.
   - The doctor's browser decrypts $K_{DEK}$, validates the 128-bit AES-GCM tag, and renders the clinical diagnosis.
2. **Emergency Tele-Triage Room & WebRTC:**
   - When an SOS alert rings, click **"Accept Emergency Call"**.
   - The WebRTC signaling bridge connects the patient/paramedic to the physician.
   - Interactive clinical precaution chat delivers instant resuscitation guidance.

### C. Security & Forensic Console
1. **Live On-Chain Security Audit Feed:**
   - Displays real-time SSE stream of smart contract events (`RecordRegistered`, `ConsentGranted`, `EmergencyAccessGranted`, `UnauthorizedTamperAttempt`).
2. **Tamper Attempt Simulation:**
   - Click **"Simulate Malicious State Mutation"**.
   - An unapproved address attempts to mutate a record's IPFS CID.
   - The `tamperProtectedUpdate` guard blocks the state change, completes the transaction with 28,825 gas, and logs the `UnauthorizedTamperAttempt` event permanently.
3. **Forensic Ingress GeoIP & Tor Tracking:**
   - View captured RPC gateway ingress packets, geographic coordinates, ISP, and Tor exit node classifications.
