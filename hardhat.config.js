import { defineConfig } from "hardhat/config";
import hardhatToolboxMochaEthers from "@nomicfoundation/hardhat-toolbox-mocha-ethers";

function normalizePrivateKey(raw, envName) {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== "string") {
    throw new Error(`[CONFIG] Invalid private key type in ${envName}.`);
  }
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const prefixed = trimmed.startsWith("0x") ? trimmed : `0x${trimmed}`;
  if (!/^0x[0-9a-fA-F]{64}$/.test(prefixed) || /^0x0{64}$/.test(prefixed)) {
    throw new Error(
      `[CONFIG] Malformed private key in ${envName}: expected non-zero 64 hex characters (optional 0x prefix).`
    );
  }
  return prefixed;
}

function buildExternalNetwork(rpcEnvName, keyEnvName, chainId, chainType) {
  const rpcUrl = String(process.env[rpcEnvName] || "").trim();
  // F66: Strict per-network private key isolation (NEVER silently reuse a testnet key or generic DEPLOYER_PRIVATE_KEY on mainnet)
  const deployerKey = normalizePrivateKey(process.env[keyEnvName], keyEnvName);
  if (!rpcUrl || !deployerKey) return null;
  return {
    type: "http",
    chainType,
    url: rpcUrl,
    chainId,
    accounts: [deployerKey],
  };
}

const networks = {
  localhost: {
    url: "http://127.0.0.1:8545",
  },
};

const sepoliaNet = buildExternalNetwork("SEPOLIA_RPC_URL", "SEPOLIA_DEPLOYER_PRIVATE_KEY", 11155111, "l1");
if (sepoliaNet) networks.sepolia = sepoliaNet;

const baseSepoliaNet = buildExternalNetwork("BASE_SEPOLIA_RPC_URL", "BASE_SEPOLIA_DEPLOYER_PRIVATE_KEY", 84532, "op");
if (baseSepoliaNet) networks.baseSepolia = baseSepoliaNet;

const baseMainnet = buildExternalNetwork("BASE_MAINNET_RPC_URL", "BASE_MAINNET_DEPLOYER_PRIVATE_KEY", 8453, "op");
if (baseMainnet) networks.base = baseMainnet;

export default defineConfig({
  plugins: [hardhatToolboxMochaEthers],
  solidity: {
    version: "0.8.24",
    settings: {
      evmVersion: "cancun",
      optimizer: {
        enabled: true,
        runs: 200,
      },
      viaIR: true,
    },
  },
  networks,
});