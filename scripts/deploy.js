/**
 * MedBlock-Share: Hardhat Smart Contract Deployment Script
 * Deploys MedBlockRegistry.sol and writes deployment metadata to data/contract_deployment.json.
 */

const fs = require('fs');
const path = require('path');
const hre = require('hardhat');

async function main() {
  const [deployer, , , , sentinel] = await hre.ethers.getSigners();
  console.log(`[Deploy] Deploying MedBlockRegistry with deployer: ${deployer.address}`);

  const Factory = await hre.ethers.getContractFactory('MedBlockRegistry');
  const contract = await Factory.deploy();
  await contract.waitForDeployment();
  const address = await contract.getAddress();

  if (sentinel) {
    const tx = await contract.setSentinel(sentinel.address, true);
    await tx.wait();
    console.log(`[Deploy] Authorized Sentinel registered: ${sentinel.address}`);
  }

  const network = await hre.ethers.provider.getNetwork();
  const dataDir = process.env.MEDBLOCK_DATA_DIR
    ? path.resolve(process.env.MEDBLOCK_DATA_DIR)
    : path.join(__dirname, '../data');
  if (!fs.existsSync(dataDir)) {
    fs.mkdirSync(dataDir, { recursive: true });
  }

  const outFile = path.join(dataDir, 'contract_deployment.json');
  const deploymentInfo = {
    contractName: 'MedBlockRegistry',
    address,
    chainId: network.chainId.toString(),
    networkName: hre.network.name,
    deployer: deployer.address,
    deployedAt: new Date().toISOString()
  };
  fs.writeFileSync(outFile, JSON.stringify(deploymentInfo, null, 2), 'utf8');

  console.log(`[Deploy] MedBlockRegistry deployed to: ${address} (chainId=${network.chainId})`);
  console.log(`[Deploy] Metadata saved to: ${outFile}`);
}

main().catch((err) => {
  console.error('[Deploy] Failed:', err);
  process.exit(1);
});
