import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function resolveBakedChainId() {
  try {
    const addrPath = path.resolve(__dirname, "src/contracts/contractAddresses.json");
    const parsed = JSON.parse(fs.readFileSync(addrPath, "utf8"));
    const cid = Number(parsed?.chainId);
    if (Number.isInteger(cid) && cid > 0) {
      return String(cid);
    }
  } catch {
    // Ignore missing or unreadable contractAddresses.json during isolated builds
  }
  return "";
}

const ipfsProxyConfig = {
  "/ipfs-rpc": {
    target: "http://127.0.0.1:5001",
    rewrite: (path) => path.replace(/^\/ipfs-rpc/, "/api/v0"),
    changeOrigin: true,
  },
  "/ipfs-gw": {
    target: "http://127.0.0.1:8080",
    rewrite: (path) => path.replace(/^\/ipfs-gw/, ""),
    changeOrigin: true,
  },
};

function stripLoopbackCspForNonLocalChains(chainIdRaw) {
  const trimmed = String(chainIdRaw || "").trim();
  const isNonLocal = trimmed !== "" && trimmed !== "31337";
  return {
    name: "genochain-prod-csp-hardening",
    transformIndexHtml(html) {
      if (!isNonLocal) return html;
      return html.replace(
        /(<meta\s+http-equiv="Content-Security-Policy"\s+content=")([^"]+)(")/i,
        (_m, prefix, policy, suffix) => {
          const cleaned = policy
            .replace(/\s+(?:https?|wss?):\/\/(?:127\.0\.0\.1|localhost):(?:\*|\d+)/gi, "")
            .replace(/\s{2,}/g, " ")
            .replace(/;\s+/g, "; ")
            .trim();
          return `${prefix}${cleaned}${suffix}`;
        }
      );
    },
  };
}

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), "");
  const envChainId = String(process.env.VITE_CHAIN_ID ?? env.VITE_CHAIN_ID ?? "").trim();
  // H-03: Fall back to baked contractAddresses.json chainId whenever VITE_CHAIN_ID is unset/empty
  const effectiveChainId = envChainId !== "" ? envChainId : resolveBakedChainId();
  const trimmedChainId = String(effectiveChainId || "").trim();
  const isNonLocal = trimmedChainId !== "" && trimmedChainId !== "31337";
  return {
    define: {
      __GENOCHAIN_NON_LOCAL_CHAIN__: JSON.stringify(isNonLocal),
    },
    plugins: [react(), stripLoopbackCspForNonLocalChains(effectiveChainId)],
    resolve: {
      alias: {
        ethers: path.resolve(__dirname, "node_modules/ethers"),
      },
    },
    server: {
      port: 3000,
      open: false,
      proxy: ipfsProxyConfig,
    },
    preview: isNonLocal ? {} : {
      proxy: ipfsProxyConfig,
    },
    build: {
      chunkSizeWarningLimit: 700,
      rollupOptions: {
        output: {
          manualChunks(id) {
            const normId = id.replace(/\\/g, "/");
            if (normId.includes("/node_modules/snarkjs/") || normId.includes("/node_modules/ffjavascript/")) {
              return "vendor-snarkjs";
            }
            if (normId.includes("/node_modules/ethers/")) {
              return "vendor-ethers";
            }
            if (normId.includes("/node_modules/react/") || normId.includes("/node_modules/react-dom/")) {
              return "vendor-react";
            }
            if (normId.includes("/node_modules/")) {
              return "vendor-utils";
            }
            if (normId.includes("/frontend/src/contracts/")) {
              return "contracts-meta";
            }
            if (normId.includes("/crypto/") || normId.includes("/ipfs/")) {
              return "genomics-core";
            }
          },
        },
      },
    },
  };
});