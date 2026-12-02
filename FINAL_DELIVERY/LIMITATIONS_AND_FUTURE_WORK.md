# MedBlock-Share: Limitations & Future Work

This document states the exact architectural, cryptographic, operational, and testing boundaries of **MedBlock-Share** (`v2.2.0`) so examiners and reviewers can evaluate the academic prototype accurately.

---

## 1. Current Scope & Disclosed Prototype Limitations

### 1.1 Academic Blockchain & Network Execution Context
- **Local Hardhat EVM Chain (`31337`)**: Docker Compose and `npm run start:evm` deploy `contracts/MedBlockRegistry.sol` onto a single-node local Hardhat JSON-RPC chain (`127.0.0.1:8545`), not a public mainnet or production consortium network.
- **Standalone Testbed Mode**: Launching via `npm start` without `RPC_URL` enters explicit `LOCAL_SIMULATION_TESTBED` mode using `BlockchainEngine`'s local disk-backed ledger instead of EVM consensus.
- **Loopback / Docker-Bridged Demo Authentication**: To enable academic live demos without browser extension wallets, `POST /api/auth/demo-session` bootstraps demo accounts (`Alice`, `Bob`, `Sentinel`), strictly gated to non-production Chain `31337` / simulation mode and restricted to loopback or Docker host-bridge clients when `ALLOW_CONTAINER_DEMO_SESSION=true`.

### 1.2 Cryptographic & Proxy Key Custody Boundaries
- **In-Memory Proxy Re-Encryption Key Storage**: Raw re-encryption keys (`rk_{A->B}`) are held off-chain in ordinary Node.js process memory (`blockchain.delegationKeyStore` `Map`) and zeroed on revocation. This is **not** hardware-backed enclave custody (no Intel SGX / AWS Nitro TEE / HSM).
- **257-Bit Prototype Safe Prime (`bbs98_pre.py` / `bbs98.js`)**: Both cryptographic implementations share a deterministic 257-bit safe prime `p = 2q + 1` (`P_HEX` / `Q_HEX`) tuned for cross-language prototyping and sub-millisecond benchmark demonstration rather than modern production asymmetric discrete-log security margins (`>= 2048-bit`).
- **Foundational BBS98 Mathematical Properties**: Classic BBS98 PRE is **bidirectional** (`rk_{B->A} = rk_{A->B}^{-1} mod q`) and susceptible to **proxy + delegatee collusion** (`sk_A = sk_B * rk_{A->B}^{-1} mod q`). In MedBlock-Share, this risk is documented rather than eliminated mathematically.
- **Metadata Integrity Helper Limitation**: When `/api/records/upload` runs via browser encryption (`encryptedPayload` mode) or simulation helper, AES-256-GCM encryption occurs client-side (`bbs98_client.js`) or in server simulation fallback; proxy transformation assumes honest proxy key isolation from unauthorized doctors.

### 1.3 Forensic Proxy & Tor Attribution Simulation
- **Network Topology vs. Physical Identity**: `daemon/forensic_daemon.js` resolves ingress proxy headers (`X-Forwarded-For` accepted strictly from `TRUSTED_PROXIES` `127.0.0.1` / `::1`) and cross-references Tor/proxy metadata (`194.26.29.112:8080`, `Frankfurt am Main, Germany`, `ASN: AS9009` in testbed scenarios).
- **Simulated Attribution Context**: In academic tamper demonstrations (`/api/tamper/simulate`), GeoIP geolocation, proxy classification, and heuristic threat scores (`98/100`) are simulated in-memory. Even in live network deployments, IP attribution identifies an ingress network intermediary or exit relay—not a verifiable physical individual.

### 1.4 WebRTC Audio/Video Hardware Scope
- **Signaling + Headless Virtual Media Transmission Verified**: Live two-tab verification (`http://localhost:4000/`) confirmed real cross-tab SDP Offer/Answer exchange, ICE negotiation, DTLS DataChannel opening, interactive precaution messaging, and real RTP packet/frame streaming (`5,124` received video frames and `9,417` received audio RTP packets on Tab A).
- **Physical Camera & Microphone Operation Not Established**: Headless browser verification lacked attached physical camera/microphone hardware, resulting in solid black synthetic video frames. Real-world clinical audio/video quality, NAT traversal via production STUN/TURN (`coturn`) relays behind institutional firewalls, and microphone acoustics remain untested against physical hardware.

### 1.5 Permanent On-Chain Record Quarantine
- **Irreversible Freeze (`isFrozen = true`)**: Calling `quarantineRecord(recordId, reason)` in `contracts/MedBlockRegistry.sol` sets `isFrozen = true` permanently, blocking subsequent `getRecord`, `tamperProtectedUpdate`, `/api/records/ciphertext`, and decryption calls with HTTP `423` / `RecordIsQuarantined`.
- **No Recovery / Unfreeze Function**: The current smart contract intentionally omits an `unquarantineRecord` governance workflow; clean sibling records and newly uploaded records remain accessible, while quarantined records stay locked.

### 1.6 Benchmark Scope & Environment Variance
- **Synthetic Clinical Dataset**: `benchmark/mimic3_benchmark.py` evaluates **synthetic** ICU vital-sign distributions (`SYNTHETIC_DEMO_DATA`), not restricted PhysioNet MIMIC-III PHI.
- **Timing & Gas Model Scope**: Local SOS CPU latency (`0.0053–0.0118 ms`) measures JSON/SHA-256 preparation only (while modeled WAN delay adds simulated `18–45 ms` 5G/FTTH latency). Storage gas savings (`99.40%` Scenario A, `99.9987%` Scenario B) are theoretical gas-cost scenario models rather than live Polygon mainnet receipts. Live 10,000-record runs on Windows/WSL2/Docker host measured `1.7938–1.9591 ms` sum of cryptographic component means vs. the reference `0.9969 ms` (`benchmark/mimic3_results.json`) due to concurrent host CPU scheduling and container virtualization overhead.

### 1.7 Non-Certified Clinical Status
- MedBlock-Share is strictly an **academic research prototype**. It is **not** HIPAA-certified, GDPR-audited by a formal Data Protection Officer, or cleared as Software as a Medical Device (SaMD / FDA). Emergency notices emit neutral triage text without autonomous diagnostic or drug-prescribing decisions.

---

## 2. Roadmap for Production Hardening & Future Research

1. **Upgrade Cryptographic Group & PRE Scheme**:
   - Migrate `BBS98` parameters from the `257-bit` prototype modulus to at least `2048-bit` / `3072-bit` safe primes or adopt **unidirectional pairing-based PRE (AFGH05)** / **threshold lattice-based PRE (e.g., Umbral)** to eliminate bidirectionality and proxy-delegatee master-key recovery collusion.
2. **Hardware-Backed Proxy Key Custody**:
   - Move `delegationKeyStore` out of application heap into an isolated KMS/HSM or confidential-computing enclave (AWS Nitro Enclaves / Intel SGX) with hardware attestation of proxy transformations.
3. **Production Web3 Wallet & Institutional Identity Integration**:
   - Disable `ALLOW_CONTAINER_DEMO_SESSION` and `/api/auth/demo-session`, integrate institutional OIDC/NPI medical-license verifiable credentials alongside hardware wallets (MetaMask / WalletConnect), and enforce role-based certificate revocation lists.
4. **TURN Relay & Physical A/V QA**:
   - Deploy authenticated TURN/STUN infrastructure (`coturn` with ephemeral HMAC credentials) and test physical clinical camera/microphone devices across restrictive hospital NAT/firewall topologies.
5. **Governed Quarantine Recovery & Multi-Sig Appeals**:
   - Add an M-of-N patient + hospital sentinel governance transaction (`appealAndRestoreRecord`) to recover records after verified key rotation and integrity re-verification.
6. **Public L2 Deployment & Real Pinning Cluster**:
   - Deploy `MedBlockRegistry.sol` to Polygon Amoy / Arbitrum Sepolia with real mainnet/L2 gas profiling, multi-node IPFS Cluster pinning (`Filecoin` / `Pinata` redundancy), and live MaxMind GeoIP2 + ASN threat-feed updates.
