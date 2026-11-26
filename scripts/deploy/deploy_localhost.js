/**
 * GenoChain Localhost Deployment Entrypoint
 * Delegates directly to the canonical scripts/deploy/deploy.js pipeline targeting `localhost`
 * with fail-closed IPFS pinning enabled by default (opt out only via ALLOW_OFFLINE_IPFS=1).
 */
if (!process.env.DEPLOY_TARGET_NETWORK) {
  process.env.DEPLOY_TARGET_NETWORK = "localhost";
}
const allowOffline =
  ["1", "true", "yes"].includes(String(process.env.ALLOW_OFFLINE_IPFS || "").trim().toLowerCase()) ||
  ["1", "true", "yes"].includes(String(process.env.ALLOW_OFFLINE_SEED || "").trim().toLowerCase());
if (!allowOffline && !process.env.REQUIRE_IPFS) {
  process.env.REQUIRE_IPFS = "1";
}
await import("./deploy.js");
