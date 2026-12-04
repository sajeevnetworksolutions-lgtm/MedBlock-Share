# MedBlock-Share: Final Startup & Operations Guide

Verified against [package.json](../package.json), [docker-compose.yml](../docker-compose.yml), [Dockerfile](../Dockerfile), [.env.example](../.env.example), [start_server.bat](../start_server.bat), and [scripts/start_local_stack.js](../scripts/start_local_stack.js).

---

## 1. Prerequisites

| Dependency | Version / Role | Notes |
| :--- | :--- | :--- |
| **Docker Desktop** | Engine `29.x` Linux engine (WSL2) | Required for containerized `ipfs/kubo:v0.29.0` + `hardhat-node` + `medblock-app` |
| **Node.js & npm** | Node `v22+` / `v24+` | Container builds use `node:22-bookworm-slim` |
| **Python 3** | Python `3.10+` / `3.11+` | Needs `cryptography` and `sympy` (`pip install cryptography sympy`) |
| **Hardhat** | `^2.30.0` | Installed locally via `npm install` |

---

## 2. Option A — Recommended Full Docker Compose Stack (Kubo IPFS + Hardhat EVM + App Server)

Runs three healthchecked services connected on a bridge network:
- `medblock-ipfs` (`ipfs/kubo:v0.29.0`) on `127.0.0.1:5001` (RPC API) and `127.0.0.1:8081` (IPFS Gateway; configurable via `IPFS_GATEWAY_PORT`)
- `medblock-hardhat-evm` (`medblock-share-runtime:latest`) on `127.0.0.1:8545` (Hardhat JSON-RPC Chain ID `31337`)
- `medblock-share-server` (`medblock-share-runtime:latest`) on `127.0.0.1:4000` (`STRICT_INFRASTRUCTURE=true`, `AUTO_DEPLOY_CONTRACT=true`)

### Step 1: Ensure Docker Desktop Linux Engine is Running (Windows)
```powershell
docker desktop start --timeout 90
docker info --format '{{.ServerVersion}} {{.OSType}}'
```
Expected output: `29.x linux`. *(Docker Desktop uses the WSL2 Linux backend under members of `docker-users`; elevated Windows service `com.docker.service` is only required for Hyper-V/Windows container modes.)*

### Step 2: Build and Start All Containers
```powershell
docker compose up -d --build
```
*(Wait until all three containers report `(healthy)`.)*

### Step 3: Verify Health & Infrastructure Connectivity
```powershell
docker compose ps
```
Check live endpoints:
- Application health (`http://localhost:4000/api/health`): confirms `"executionMode": "EVM_CONTRACT_CONNECTED"`, `"ipfsBackend": "LIVE_KUBO_IPFS_HTTP_RPC"`, `"isKuboConnected": true`, `"isContractConnected": true`.
- Kubo RPC (`POST http://127.0.0.1:5001/api/v0/version`): confirms live Kubo `0.29.0` daemon.
- Hardhat JSON-RPC (`http://127.0.0.1:8545`): accepts `eth_chainId` (`0x7a69` = `31337`).

### Step 4: Open Web Dashboard
Navigate to **`http://localhost:4000/`** in a modern WebRTC-capable browser (Light Mode interface).

---

## 3. Option B — Native Local Integrated EVM Stack (No Docker)

Runs a local Hardhat JSON-RPC node (`127.0.0.1:8545`), deploys `MedBlockRegistry.sol`, and starts `server/app_server.js` using persistent local disk storage (`data/ipfs_chunks/` fallback unless `IPFS_API_URL` points to an external Kubo node):

```powershell
# First-time setup
npm install
pip install cryptography sympy
npx hardhat compile

# Windows 1-Click Launcher
.\start_server.bat

# Or cross-platform npm script
npm run start:evm
```

---

## 4. Option C — Standalone Simulation Testbed (In-Memory / Disk Ledger Only)

Runs `server/app_server.js` directly in `LOCAL_SIMULATION_TESTBED` mode without an external EVM RPC node:
```powershell
npm start
```

---

## 5. Available Validation & Benchmark Commands

All scripts defined in [package.json](../package.json):

| Command | Scope |
| :--- | :--- |
| `npm test` | Runs 44 automated Node.js unit, crypto, security, credential/lockout, Kubo adapter, and HTTP E2E tests (`test/comprehensive_suite.test.js`, `test/e2e_server_pipeline.test.js`) |
| `npm run test:evm` | Launches a fresh Hardhat JSON-RPC node on `18545`, deploys `MedBlockRegistry.sol`, and verifies on-chain transactions (`test/evm_integration.test.js`) |
| `npx hardhat test` | Runs 10 Solidity smart contract unit and gas bound tests (`test/medblock.test.js`) |
| `npm run test:crypto` | Executes Python <-> Node.js cross-language BBS98 + AES-256-GCM interoperability suite (`test/test_cross_crypto.py`) |
| `node scripts/verify_direct.js` | Direct in-process assertion verification across crypto, IPFS CID, simulated tamper guard, and telemetry |
| `npm run benchmark` | Runs the 10,000-record Python benchmark (`benchmark/mimic3_benchmark.py`; pass `-- --out <path>` to avoid overwriting `benchmark/mimic3_results.json`) |

---

## 6. Stopping Services Safely

### Docker Compose Stack
```powershell
# Stop containers while preserving persistent volumes (ipfs_data and medblock_data):
docker compose stop

# Or remove containers cleanly while preserving named volumes:
docker compose down

# (Optional) Remove containers AND wipe persisted blockchain/IPFS/runtime volumes:
docker compose down -v
```

### Native Stack
Press `Ctrl + C` in the terminal running `npm run start:evm`, `start_server.bat`, or `npm start`. `server/app_server.js` registers `SIGINT`/`SIGTERM` handlers to flush state files (`blockchain_state.json`, `forensic_incidents.json`, `tele_triage_state.json`, `user_profiles.json`) cleanly before exiting.
