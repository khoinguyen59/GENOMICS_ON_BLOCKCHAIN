/**
 * @file timelockProposalHelper.js
 * @description Resolves contract-specific GenomicTimelock address and exact per-timelock getMinDelay() (FE-03, FE-06).
 */
import { ethers } from "ethers";

/**
 * Resolve the target contract's owning Timelock address and its exact `getMinDelay()` value.
 * Prevents encoding `telemetry.timelockMinDelay` from Contract A's Timelock when scheduling for Contract B's Timelock.
 * @param {object} params
 * @param {string} params.targetKey - "registry" | "token" | "nft" | "zkVerifier"
 * @param {object} params.telemetry - AdminPortal governance telemetry snapshot
 * @param {string} [params.fallbackTimelockAddress=""] - Fallback configured timelock address
 * @returns {{ timelockAddr: string, minDelaySec: number, delayBig: bigint }}
 */
export function resolveTimelockProposalTarget({
  targetKey,
  telemetry = {},
  fallbackTimelockAddress = ""
} = {}) {
  const safeTelemetry = telemetry && typeof telemetry === "object" ? telemetry : {};
  const targetSpecificTimelock =
    (targetKey === "registry" && safeTelemetry.isRegistryTimelock && safeTelemetry.registryOwner) ||
    (targetKey === "token" && safeTelemetry.isTokenTimelock && safeTelemetry.tokenOwner) ||
    (targetKey === "nft" && safeTelemetry.isNftTimelock && safeTelemetry.nftOwner) ||
    (targetKey === "zkVerifier" && safeTelemetry.isZkTimelock && safeTelemetry.zkVerifierOwner) ||
    "";

  const timelockAddr =
    targetSpecificTimelock ||
    safeTelemetry.timelockAddress ||
    safeTelemetry.registryOwner ||
    fallbackTimelockAddress ||
    "";

  if (!ethers.isAddress(timelockAddr)) {
    throw new Error("GenomicTimelock address unavailable.");
  }

  const lowerAddr = timelockAddr.toLowerCase();
  const delayMap = safeTelemetry.timelockDelaysByAddress;
  let resolvedDelay = null;

  if (delayMap instanceof Map && delayMap.has(lowerAddr)) {
    resolvedDelay = Number(delayMap.get(lowerAddr));
  } else if (delayMap && typeof delayMap === "object" && Object.prototype.hasOwnProperty.call(delayMap, lowerAddr)) {
    resolvedDelay = Number(delayMap[lowerAddr]);
  }

  if (!Number.isFinite(resolvedDelay) || resolvedDelay < 0) {
    resolvedDelay = Number(safeTelemetry.timelockMinDelay || 0);
  }
  const safeDelaySec = Number.isFinite(resolvedDelay) && resolvedDelay >= 0 ? Math.floor(resolvedDelay) : 0;

  return {
    timelockAddr,
    minDelaySec: safeDelaySec,
    delayBig: BigInt(safeDelaySec)
  };
}
