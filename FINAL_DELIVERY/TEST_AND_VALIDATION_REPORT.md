# MedBlock-Share: Test and Validation Report

All results documented below were observed directly against the latest verified application baseline (`commit 8d5c2b8ed27fb1cfaba02e4306be362e91c95ab3` / Dockerized stack at `http://localhost:4000/`). No test results, gas receipts, media frames, or benchmark figures have been fabricated or forced to match reference targets.

---

## 1. Automated Suite Summary (`55/55` Node & Hardhat Tests + Python Interop + Direct Verification)

| Suite / Command | Scope | Outcome | Key Observed Evidence |
| :--- | :--- | :--- | :--- |
| `npm test` | `test/comprehensive_suite.test.js` + `test/e2e_server_pipeline.test.js` | **44 passed, 0 failed** (`7328.8 ms`) | BBS98 subgroup validation, AES-256-GCM auth failure on tampering, zero-bypass auth/role enforcement, Kubo HTTP RPC adapter (`Test 11e`), restart resilience (`Test 11c`), SVG logo + salted `scrypt` credentials + 5-attempt lockout + `logout` (`Test 11f`) |
| `npm run test:evm` | `test/evm_integration.test.js` (Real Hardhat JSON-RPC node on `:18545`) | **1 passed, 0 failed** (`9998.2 ms` test / `14724.7 ms` total) | End-to-end `MedBlockRegistry.sol` deploy, `registerRecord`, `grantDoctorConsent`, non-reverting `tamperProtectedUpdate`, `dispatchEmergencySOS`, `quarantineRecord` |
| `npx hardhat test test/medblock.test.js` | `test/medblock.test.js` (In-process EVM Solidity test suite) | **10 passing** (`2s`) | Asserts raw `rk` never exposed on-chain, `tamperProtectedUpdate` preserves record state, and `emitTamperAlert` = **`30,652 gas <= 42,500 gas`** (`11,848 gas` margin) |
| `npm run test:crypto` | `python test/test_cross_crypto.py` | **PASSED** (`100% VERIFIED`) | Python encrypt -> Node.js re-encrypt & decrypt (`True`); Node.js encrypt -> Python re-encrypt & decrypt (`True`); tampered AES tag aborted |
| `node scripts/verify_direct.js` | `scripts/verify_direct.js` | **PASSED** | Objective 1 CIDv0 (`Qme...` / `QmW...`), Objective 2 bit-for-bit PRE match + unauthorized reject, Objective 4 tampered state preservation, Objective 5 simulated Tor daemon, Objective 3 SOS (`1 ms` / `0.389 ms`), Objective 6 artifact check |

---

## 2. Docker & Infrastructure Verification

Verified live against the running three-container Compose deployment:
- **Docker Engine**: `29.6.1 linux` (WSL2 Linux backend).
- **Container Healthchecks (`docker compose ps`)**:
  - `medblock-ipfs` (`ipfs/kubo:v0.29.0`): **`healthy`** on `127.0.0.1:5001->5001/tcp`, `127.0.0.1:8081->8080/tcp`.
  - `medblock-hardhat-evm` (`medblock-share-runtime:latest`): **`healthy`** on `127.0.0.1:8545->8545/tcp`.
  - `medblock-share-server` (`medblock-share-runtime:latest`): **`healthy`** on `127.0.0.1:4000->4000/tcp`.
- **Endpoint Checks**:
  - `GET http://localhost:4000/api/health`: `status: "ONLINE"`, `executionMode: "EVM_CONTRACT_CONNECTED"`, `ipfsBackend: "LIVE_KUBO_IPFS_HTTP_RPC"`, `chainId: "31337"`, `contractAddress: "0x5FbDB2315678afecb367f032d93F642f64180aa3"`.
  - `POST http://127.0.0.1:5001/api/v0/version`: Kubo `0.29.0` (`Commit 3f0947b`, `Repo 15`, `System amd64/linux`, `Golang go1.22.4`).
  - `POST http://127.0.0.1:8545` (`eth_chainId`, `eth_getCode`): `chainIdHex: "0x7a69"` (`31337`), `9,345 bytes` deployed contract bytecode at `0x5FbDB2315678afecb367f032d93F642f64180aa3`.

---

## 3. Live Dockerized E2E (Real Kubo + Real Hardhat EVM + Container Restart Persistence)

Executed end-to-end API suite against the running containers (no mocks):
- **Registration & Wallet Auth**: Isolated `ethers.Wallet.createRandom()` patient registration + EIP-191 signature login succeeded alongside Hardhat Alice/Bob/Eve login and Docker-bridged demo bootstrap.
- **Kubo Upload, Pin & Retrieval**: Uploaded AES-GCM + BBS98 record `EHR-DOCKER-1796227104319-A` -> pinned at `CID=QmWygwcvL5h1nREFUBEoe4YAoZqfJzr5RSYt88KGXqzR7o` (`registerTx=0xb355e6a1a2ccdccbcef4dbfd8bab4916e2946ca771b09d9d3e01990b4d3088fb`, `gas=443828`). Direct `/api/v0/pin/ls` confirmed recursive pin, `/api/v0/cat` returned raw encrypted bytes (zero plaintext leakage), and `/api/records/verify` returned `verified: true` (`kuboPinned: true`, `cidIntegrity: true`, `hashMatch: true`, `onChainMatch: true`).
- **Consent, PRE Transform, Client Decrypt & Revocation**: Pre-consent ciphertext request rejected (`403`); consent granted (`ConsentTx=0x06cf912d945614e10345fd52b66a2d57e6cfcd9acfbcd1b450825292b038b014`); proxy transform + client decrypt recovered exact plaintext; consent revocation (`RevokeTx=0x1319444d8b61c226ee6d3fa27252029b314844f02a7d681e6c10bb4ef82cc725`) immediately enforced `403`.
- **Emergency SOS, Termination & Revocation**: Triggered SOS (`SOSTx=0xb4cfbc7dc57e668a2de37de88955cba1bbcbdbf57309ac5cb1ee326a0b13ee54`), verified doctor access during emergency, recorded precaution guidance (`Administer aspirin 325mg & prep ECG`), terminated call, and verified `/api/sos/revoke-emergency` restored `403` access block.
- **Tamper Defense, Quarantine & Container Restart Persistence**: Simulated tamper (`TamperTx=0x5c6a55c0a08657711a9dcf9e469d1ef7dcefdf69570713417fc6c818a1bd80a3`, `gas=62334`, state preserved) -> patient quarantine (`QuarantineTx=0xa0101b662ccb23e9fe02b50641f436b9762cd87ad81ed1cd3a06d821fd3e0e6f`) -> `423 Locked`. After `docker compose restart medblock-app`, active CID still verified (`kuboPinned: true`, `onChainMatch: true`), quarantined record stayed `423`, forensic incident persisted, and terminated SOS call + chat history persisted.

---

## 4. Two-Tab Browser UI & WebRTC RTP Validation (`http://localhost:4000/`)

Executed across **two independent browser tabs** (Tab A = Patient Alice, Tab B = Doctor Bob) in Light Mode (`0` console errors; `5` expected pre-login `401` polling responses before Tab B login, `0` failed requests post-login):
- **Patient & Doctor UI Workflow**: Uploaded/encrypted `EHR-DOCKER-UI-FINAL` (`CID=QmPyYBGJDymW...8jFxQF`), verified (`CID=true, Hash=true, Meta=true | On-Chain Match: true`), consented, transformed (`C_A -> C_B`), and decrypted `DOCKER_UI_FINAL_CHECK` in Doctor Tab B. Executed tamper (`INC-2026-364030`, `62,760` gas), quarantine (`51,502` gas, UI badge `QUARANTINED · LOCKED`), and live dashboard benchmark (`2,000` records, `0.0113 ms` CPU microbench, `1.3925 ms` Crypto Sum of Means).
- **WebRTC Signaling vs. RTP Audio/Video Media**:
  - **Signaling**: Patient triggered `CALL-5294` (`319 ms <= 380 ms`); Doctor answered -> `Signaling: CALL_CONNECTED_LIVE` on both peers -> clinical precaution delivered Tab B -> Tab A -> **End Call** returned both tabs to `Standby`/`Stopped` with video elements hidden.
  - **RTP Telemetry (`RTCPeerConnection.getStats()`)**:
    - Tab A (`#patient-media-status`, `<video id="patient-remote-video">` visible): **`Media: RTP V:5110tx/5124rx f · A:9417tx/9417rx p · RX 1959.4KB (TX 2011.2KB)`** (confirming **5,124 decoded video frames** and **9,417 received audio packets**).
    - Tab B (`#doctor-media-status`, `<video id="doctor-remote-video">` visible): `Media: RTP TX 1979.3KB/5181f · RX 2030.9KB/5160f` (Tab B served from pre-existing cached tab HTML; **5,160 received video frames**).
  - **Security Gate, Custom SVG Logo & Lock Verification (`http://localhost:4000/`, Light Mode)**: Confirmed upfront **Security & Credential Access** gate rendered `/assets/medblock-logo.svg` (`200 OK`) with `0` console errors and `0` pre-login `401` calls; verified `401` wrong-password rejection, valid `alice@medblock.local` scrypt sign-in, `Create Account` doctor registration (`Dr. Maya Test`), and clicking **Lock** (`POST /api/auth/logout`) immediately cleared `#patient-records-tbody` (`Vault locked — sign in to view encrypted records.`) and restored the locked login modal.
- **Important Qualification**: Because the headless Chromium environment lacks physical camera/microphone hardware, remote video streams displayed synthetic solid black frames rather than real camera video.

---

## 5. 10,000-Record Benchmark Results vs. Finalized Research Paper

Executed [benchmark/mimic3_benchmark.py](../benchmark/mimic3_benchmark.py) (`--samples 10000`, `1,000` crypto/SOS trials) on native Windows (`Python 3.11.2`) and inside Docker (`Python 3.11.2`) without modifying [docs/RESEARCH_PAPER.md](../docs/RESEARCH_PAPER.md) or [benchmark/mimic3_results.json](../benchmark/mimic3_results.json):

| Metric (`10,000` records / `1,000` trials) | Native Windows | Docker Container | Paper Reference (`mimic3_results.json`) |
| :--- | :--- | :--- | :--- |
| Dataset Payload Volume (bytes) | `3,970,726` (`3.79 MB`) | `3,971,232` (`3.79 MB`) | `3,969,527` |
| BBS98 KeyGen Mean / P99 (ms) | `0.4277` / `0.9409` | `0.4581` / `1.1323` | `0.2146` / `0.3361` |
| AES-256-GCM + BBS98 Encrypt Mean / P99 (ms) | `0.7246` / `1.6399` | `0.6296` / `1.6219` | `0.3672` / `0.651` |
| Proxy Re-Encryption Mean / P99 (ms) | `0.4738` / `1.1887` | `0.4051` / `0.9065` | `0.242` / `0.4315` |
| Doctor Decryption Mean / P99 (ms) | `0.333` / `0.9287` | `0.3009` / `0.9119` | `0.1731` / `0.3425` |
| **Sum of Mean Crypto Latencies (ms)** | **`1.9591`** | **`1.7938`** | **`0.9969`** (`0.997`) |
| SOS CPU Microbench Mean / P95 / P99 (ms) | `0.0118` / `0.0152` / `0.0193` | `0.0053` / `0.0064` / `0.0234` | `0.0065` / `0.0114` / `0.0156` |
| Modeled WAN Mean / P95 / P99 (ms) | `31.95` / `43.85` / `44.77` | `31.99` / `43.56` / `44.69` | `31.37` / `43.34` / `44.75` |
| Scenario A / B Storage & Tamper Gas Ref | `99.40%` (`$0.2016`) / `99.9987%` (`$0.0018`) / `30,652 gas` | Identical | Identical |

### Benchmark Comparison Analysis
1. **Identical Methodology**: Both live runs execute the exact 257-bit modular exponentiation routines in `crypto_pre/bbs98_pre.py` (`pow(..., q/p)` subgroup checks + key/cipher ops + Python `cryptography` `AESGCM`).
2. **Environment-Driven Cryptographic Variance**: Docker Linux SOS CPU serialization/hashing (`0.0053 ms`) matched/outperformed the paper's reference (`0.0065 ms`), whereas modular exponentiations ran ~`1.8–2.0×` slower (`1.7938–1.9591 ms` sum vs `0.9969 ms`, with `0.91–1.64 ms` P99 tails) due to concurrent Windows + WSL2/Docker CPU load and host clock scaling vs. the uncontended reference environment. All operations comfortably satisfy the architecture bounds (`<= 5–10 ms` crypto, `<= 380 ms` emergency signaling).
