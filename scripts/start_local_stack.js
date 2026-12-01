/**
 * MedBlock-Share: Reproducible Local Integrated Stack Runner
 * Starts a local Hardhat EVM JSON-RPC node (127.0.0.1:8545), waits for readiness,
 * connects/deploys MedBlockRegistry.sol, and launches server/app_server.js on port 4000.
 */

const { spawn } = require('child_process');
const path = require('path');

const ROOT_DIR = path.resolve(__dirname, '..');
const RPC_PORT = process.env.EVM_RPC_PORT || '8545';
const RPC_URL = process.env.RPC_URL || `http://127.0.0.1:${RPC_PORT}`;

async function waitForRpc(url, timeoutMs = 25000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] })
      });
      if (res.ok) {
        const json = await res.json();
        if (json && json.result) return json.result;
      }
    } catch (e) {}
    await new Promise((r) => setTimeout(r, 400));
  }
  throw new Error(`Timed out waiting for Hardhat EVM JSON-RPC node at ${url}`);
}

async function main() {
  console.log('[*] Starting local Hardhat EVM JSON-RPC node on ' + RPC_URL + ' ...');
  const hhCli = path.join(ROOT_DIR, 'node_modules/hardhat/internal/cli/cli.js');

  const hardhatProc = spawn(process.execPath, [hhCli, 'node', '--hostname', '127.0.0.1', '--port', String(RPC_PORT)], {
    cwd: ROOT_DIR,
    stdio: ['ignore', 'pipe', 'pipe']
  });

  hardhatProc.stdout.on('data', (chunk) => {
    const line = chunk.toString();
    if (line.includes('Started HTTP') || line.includes('Error')) {
      process.stdout.write(`[Hardhat EVM] ${line}`);
    }
  });
  hardhatProc.stderr.on('data', (chunk) => {
    process.stderr.write(`[Hardhat EVM ERR] ${chunk.toString()}`);
  });

  let appProc = null;
  const shutdown = () => {
    if (appProc && !appProc.killed) appProc.kill('SIGTERM');
    if (hardhatProc && !hardhatProc.killed) hardhatProc.kill('SIGTERM');
    setTimeout(() => process.exit(0), 500).unref();
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);

  try {
    const chainHex = await waitForRpc(RPC_URL);
    console.log(`[+] Hardhat EVM node ready (chainId=${chainHex}). Launching MedBlock-Share Server...`);

    const env = {
      ...process.env,
      RPC_URL,
      AUTO_DEPLOY_CONTRACT: 'true'
    };

    appProc = spawn(process.execPath, [path.join(ROOT_DIR, 'server/app_server.js')], {
      cwd: ROOT_DIR,
      env,
      stdio: 'inherit'
    });

    appProc.on('exit', (code) => {
      console.log(`[*] App server exited with code ${code}; stopping Hardhat EVM node...`);
      if (!hardhatProc.killed) hardhatProc.kill('SIGTERM');
      process.exit(code || 0);
    });
  } catch (err) {
    console.error('[-] Failed to boot local EVM stack:', err.message);
    if (!hardhatProc.killed) hardhatProc.kill('SIGTERM');
    process.exit(1);
  }
}

main();
