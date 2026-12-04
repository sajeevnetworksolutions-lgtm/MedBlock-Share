# MedBlock-Share: Live Demonstration Guide (15–20 Minutes)

Designed for academic project evaluation and faculty/examiner live walkthroughs against the Dockerized stack (`http://localhost:4000/`).

---

## Pre-Demo Checklist (2 Minutes Before Start)

1. Verify all three Docker containers are `healthy`:
   ```powershell
   docker compose ps
   ```
   Confirm: `medblock-ipfs` (`5001`, `8081`), `medblock-hardhat-evm` (`8545`), `medblock-share-server` (`4000`).
2. Confirm `/api/health`:
   Open `http://localhost:4000/api/health` (or run `Invoke-RestMethod http://localhost:4000/api/health`) and verify:
   - `executionMode`: `"EVM_CONTRACT_CONNECTED"`
   - `ipfsBackend`: `"LIVE_KUBO_IPFS_HTTP_RPC"`
   - `contractAddress`: deployed `MedBlockRegistry.sol` address (`0x5FbDB2315678afecb367f032d93F642f64180aa3`)
3. Open **two browser windows/tabs side by side** at `http://localhost:4000/` (so Patient Alice and Doctor Bob operate as independent peers during WebRTC signaling).

---

## Step-by-Step 15–20 Minute Walkthrough

### Step 1 — System Architecture & Health Verification (1.5 min)
- **Action**: Show Tab A at `http://localhost:4000/`. Point to the top green status pill (`Solidity EVM Connected (0x5FbD...0aa3) · Kubo IPFS`).
- **Expected Outcome**: Light-Mode interface loads cleanly with four navigation tabs: `Patient Vault`, `Doctor Tele-Triage`, `Tamper Forensics`, and `Synthetic ICU Benchmark`.
- **Technical Concept**: Confirms live JSON-RPC connection to Hardhat EVM (`31337`), deployed `MedBlockRegistry.sol`, live Kubo `0.29.0` HTTP RPC, and Server-Sent Events (`/api/events`).

### Step 2 — Security Portal Sign-In, Lock & BBS98 Key Management (1.5 min)
- **Action**:
  - In **Tab A**, sign in on the upfront **Security & Credential Access** gate using `alice@medblock.local` / `MedBlock#Alice2026` (or create a fresh user via **Create Account** / EIP-191 wallet / testbed button). Optionally click **Rotate BBS98 Keypair** or test clicking **Lock** (`#logout-session-btn`) to verify vault DOM reset and re-sign in.
  - In **Tab B**, sign in as Doctor Bob (`bob@medblock.local` / `MedBlock#Bob2026`) so Tab B authenticates cleanly as `0x3c44...93bc (Doctor)`.
- **Expected Outcome**: `CREDENTIAL AUTHENTICATION VERIFIED` banner appears; top bar shows `0x7099...79c8 (Patient)` and **Lock**; `Patient BBS98 PK: 0x... (Subgroup Verified)` updates cleanly on Alice's panel.
- **Technical Concept**: Demonstrates salted `scrypt` credential verification (`timingSafeEqual`), 5-attempt brute-force lockout (`429`), per-tab isolated bearer tokens, instant token revocation on **Lock** (`POST /api/auth/logout`), EIP-191 signature login, and BBS98 prime-order subgroup validation ($pk^q \equiv 1 \pmod p$).

### Step 3 — Client-Side Encryption & Record Upload to Kubo IPFS + EVM (2 min)
- **Action**: In **Tab A (`Patient Vault`)**, click **Upload & Encrypt Medical File**. Enter Record ID `EHR-VIVA-LIVE-01`, Type `DICOM_CARDIAC_CT_SCAN`, and confidential note `PATIENT_CARDIAC_BASELINE_138BPM`, then submit.
- **Expected Outcome**: Browser WebCrypto generates a fresh 256-bit DEK and 96-bit IV, encrypts client-side (`bbs98_client.js`), pins encrypted bytes to Kubo IPFS (`POST /api/records/upload`), registers the `Qm...` CID and `SHA-256` commitment on Hardhat EVM, and lists `EHR-VIVA-LIVE-01` (`ACTIVE`) in the Patient Medical Vault table.
- **Technical Concept**: Zero plaintext touches the server ledger, IPFS daemon, or blockchain—fulfilling off-chain encryption and GDPR crypto-erasure readiness.

### Step 4 — Live Kubo Storage & Blockchain Integrity Verification (1.5 min)
- **Action**: Click **Verify** on row `EHR-VIVA-LIVE-01` in **Tab A** (`GET /api/records/verify?recordId=EHR-VIVA-LIVE-01`). *(Optional CLI proof)*: run `docker exec medblock-ipfs ipfs pin ls --type=recursive | Select-String <CID>` or inspect `/api/v0/cat`.
- **Expected Outcome**: Toast displays `RECORD INTEGRITY VERIFIED · EHR-VIVA-LIVE-01: VERIFIED (CID=true, Hash=true, Meta=true | On-Chain Match: true)`.
- **Technical Concept**: End-to-end cryptographic verification comparing Kubo pin state (`/api/v0/pin/ls`), retrieved ciphertext bytes (`/api/v0/cat`), AES-GCM tag + SHA-256 integrity hash, and Solidity `getRecord()`.

### Step 5 — Consent Grant, PRE Transformation & Doctor Decryption (2.5 min)
- **Action**:
  1. *(Prove Deny-by-Default)* In **Tab B (`Doctor Tele-Triage`)**, attempt to access `EHR-VIVA-LIVE-01` before consent is granted (if consent was previously revoked), observing fail-closed `403` denial.
  2. In **Tab A**, ensure Doctor address `0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC` is entered and click **Grant / Refresh Consent** (`POST /api/consent/grant`).
  3. Switch to **Tab B (`Doctor Tele-Triage`)**, refresh patient directory (`GET /api/doctor/patients`), select `EHR-VIVA-LIVE-01`, and click **Proxy Transform & Client Decrypt**.
- **Expected Outcome**: `PRE Re-Key Status: BBS98 rk_{A->B} Active` on Tab A; Tab B shows `Consent Verified: YES (PRE Valid)`, transforms $c_1' = c_1^{rk_{A \to B}} \pmod p$ via `POST /api/crypto/proxy-transform`, fetches ciphertext from Kubo, and decrypts exact plaintext `PATIENT_CARDIAC_BASELINE_138BPM` in the browser using `sk_B`.
- **Technical Concept**: Mathematical Blaze-Bleumer-Strauss atomic PRE delegation where raw `rk_{A->B}` never touches the Solidity chain (only `keccak256(rk)` commitment is stored).

### Step 6 — Immediate Consent Revocation Verification (1 min)
- **Action**: Click **Revoke** on Tab A (`POST /api/consent/revoke`), then retry accessing/decrypting `EHR-VIVA-LIVE-01` in Tab B. (After demonstrating revocation, re-click **Grant / Refresh Consent** if needed later.)
- **Expected Outcome**: `delegationKeyStore` entry is wiped and on-chain consent revokes immediately; Doctor decryption fails closed (`403`).
- **Technical Concept**: Enforces dynamic, patient-controlled revocation without waiting for off-chain key expiration.

### Step 7 — 1-Click Emergency SOS Dispatch (1.5 min)
- **Action**: In **Tab A**, click the red **TRIGGER EMERGENCY SOS** button (`POST /api/sos/trigger`).
- **Expected Outcome**: `Signaling Latency` updates (`< 380 ms`), `#webrtc-call-id` (`CALL-...`) room opens (`Signaling: SDP Offer Sent`), and on **Tab B (`Doctor Tele-Triage`)**, real-time SSE updates `#doctor-radar-vitals` (`HR 138 bpm · BP 184/112 · SpO2 89%`) and `#doctor-webrtc-badge` (`Signaling: SDP Offer Ready`). On-chain `EmergencySOSTriggered` activates Doctor Bob's time-bounded emergency override.
- **Technical Concept**: Demonstrates decoupled emergency signaling telemetry (`< 380 ms`) and contract-audited temporary clinician override.

### Step 8 — Two-Tab WebRTC A/V Media, RTP Stats & Clean Termination (2.5 min)
- **Action**:
  1. In **Tab B**, click **ACCEPT & ANSWER WEBRTC** (`POST /api/sos/accept` + SDP Answer + ICE).
  2. Observe `#doctor-webrtc-badge` and `#patient-webrtc-state-badge` transition to `Signaling: CALL_CONNECTED_LIVE`.
  3. Point out `#patient-media-status` (`Media: RTP V:<tx>/<rx> f · A:<tx>/<rx> p · RX <KB>`) and the remote `<video>` elements after ~3–5 seconds.
  4. Send a clinical instruction from Tab B (`Keep resting and monitor SpO2`) -> confirm immediate appearance in Tab A's `Doctor Emergency Precautions Stream`.
  5. Click **End Call** (`POST /api/sos/terminate`), and optionally **End Emergency Override** on Tab A (`POST /api/sos/revoke-emergency`).
- **Expected Outcome**: Live RTP audio packets and video frames increment on both tabs (synthetic stream in headless environments without physical webcam); **End Call** closes `RTCPeerConnection`s, stops `MediaStream` tracks, resets badges to `Standby`/`Stopped`, and revokes emergency override when ended.
- **Technical Concept**: Explicit separation of WebRTC signaling (`SDP`/`ICE`/DTLS DataChannel) from actual RTP audio/video frame transmission (`RTCPeerConnection.getStats()`) and clean session teardown.

### Step 9 — Non-Reverting Tamper Attack Detection & Defensive Quarantine (2.5 min)
- **Action**:
  1. Open the **Tamper Forensics** tab, select `EHR-VIVA-LIVE-01`, keep attacker Eve (`0x90F7...b906`) and proxy header (`194.26.29.112:8080`), and click **EXECUTE UNAUTHORIZED TAMPER ATTACK** (`POST /api/tamper/simulate`).
  2. Point out the purple forensic security alert banner (`Tamper neutralized and state preserved!`), persistent incident log entry (`INC-2026-...`), and preserved CID in Patient Vault.
  3. Click **1-Click Quarantine Record** (`POST /api/tamper/quarantine`) on the incident or in Vault actions.
  4. Return to **Patient Vault** and observe `EHR-VIVA-LIVE-01` now shows **`QUARANTINED · LOCKED`** (and reload browser tab to prove persistence).
- **Expected Outcome**: Hardhat executes `tamperProtectedUpdate` with transaction status `0x1`, emits persistent `UnauthorizedTamperAttempt` without mutating state, and `quarantineRecord` freezes further reads with HTTP `423`.
- **Technical Concept**: Demonstrates the resolution of the **EVM Revert-Logging Paradox** and realistic proxy-topology attribution disclosures.

### Step 10 — Benchmark Dashboard Verification (1.5 min)
- **Action**:
  1. Open **Synthetic ICU Benchmark** (`GET /api/benchmark`), compare the loaded reference paper metrics (`0.9969 ms` sum of means, `30,652 gas`), and click **Run Live Reproducible Benchmark** (`POST /api/benchmark/run`) inside the Docker container.
  2. Reference [VIVA_QUESTIONS_AND_ANSWERS.md](./VIVA_QUESTIONS_AND_ANSWERS.md) offline during examiner Q&A.
- **Expected Outcome**: Live Python benchmark completes cleanly inside `medblock-share-server` and renders updated component latencies cleanly on the dashboard.
- **Technical Concept**: Reproducible empirical benchmarking distinguishing CPU microbenchmark latency from theoretical WAN and storage cost models.
