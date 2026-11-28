import { ethers } from "ethers";
import { formatVerificationKeyForSolidity } from "../../../../crypto/zk/groth16_prover.js";

export const TIMELOCK_ACTIONS = [
  "setCapsuleDispatcher",
  "disableCapsuleDispatcher",
  "setCommitRevealRequired",
  "setLegacyRegistrationDisabled",
  "setZkVerifier",
  "setGenomicsRegistry",
  "setFaucetConfig",
  "setRequireLabAttestation",
  "setBountyCreationPaused",
  "resolveEscrowDispute",
  "setApprovedLabAttestor",
  "emergencyCancelBounty",
  "setupVerificationKeyV2",
  "mint",
  "rescueTokens",
  "rescueSatelliteTokens",
];

const REGISTRY_TIMELOCK_ABI = [
  "function setCapsuleDispatcher(address newDispatcher)",
  "function disableCapsuleDispatcher()",
  "function setCommitRevealRequired(bool required)",
  "function setLegacyRegistrationDisabled(bool disabled)",
  "function setZkVerifier(address newVerifier)",
  "function resolveEscrowDispute(uint256 dataId, address buyer, bool refundBuyer)",
  "function rescueTokens(address tokenAddress, address to, uint256 amount)",
  "function rescueSatelliteTokens(address satellite, address tokenAddress, address to, uint256 amount)",
];

const TOKEN_TIMELOCK_ABI = [
  "function setFaucetConfig(bool enabled, bool voucherRequired, address signerAddr)",
  "function mint(address to, uint256 amount)",
  "function rescueTokens(address tokenAddress, address to, uint256 amount)",
];

const NFT_TIMELOCK_ABI = [
  "function rescueTokens(address tokenAddress, address to, uint256 amount)",
];

const ZK_TIMELOCK_ABI = [
  "function setGenomicsRegistry(address registryAddr)",
  "function setRequireLabAttestation(bool required)",
  "function setBountyCreationPaused(bool paused)",
  "function setApprovedLabAttestor(address lab, bool approved)",
  "function emergencyCancelBounty(uint256 bountyId)",
  "function rescueTokens(address tokenAddress, address to, uint256 amount)",
  "function setupVerificationKeyV2(uint256[2] alphaPt, uint256[2][2] betaPt, uint256[2][2] gammaPt, uint256[2][2] deltaPt, uint256[2] ic0Pt, uint256[2] ic1Pt, uint256[2] ic2Pt, uint256[2] ic3Pt)",
];

function parseRescueTokenAmountWei(rescueAmountInput, rawDecimals, isVi) {
  const decNum = rawDecimals === undefined || rawDecimals === null || rawDecimals === "" ? 18 : Number(rawDecimals);
  if (!Number.isInteger(decNum) || decNum < 0 || decNum > 36) {
    throw new Error(
      isVi
        ? "Số chữ số thập phân (decimals) của token ERC-20 phải là số nguyên từ 0 đến 36."
        : "ERC-20 token decimals must be an integer between 0 and 36."
    );
  }
  const amtStr = String(rescueAmountInput ?? "").trim();
  if (!/^\d+(?:\.\d+)?$/.test(amtStr)) {
    throw new Error(isVi ? "Số lượng token cứu hộ không hợp lệ." : "Invalid rescue token amount.");
  }
  const fracPart = amtStr.includes(".") ? amtStr.split(".")[1] : "";
  if (fracPart.length > decNum) {
    throw new Error(
      isVi
        ? `Token này chỉ hỗ trợ tối đa ${decNum} chữ số thập phân.`
        : `Target ERC-20 token supports at most ${decNum} decimal places.`
    );
  }
  let amtWei;
  try {
    amtWei = ethers.parseUnits(amtStr, decNum);
  } catch {
    throw new Error(isVi ? "Số lượng token cứu hộ không hợp lệ." : "Invalid rescue token amount.");
  }
  if (amtWei <= 0n) {
    throw new Error(isVi ? "Số lượng token cứu hộ phải lớn hơn 0." : "Rescue token amount must be greater than 0.");
  }
  return amtWei;
}

/**
 * Encodes target contract & calldata for all 16 owner-gated GenoChain admin functions
 * routed through GenomicTimelock (F75 / S4-NEW-03).
 * @param {object} params
 * @returns {{ target: string, innerCalldata: string, targetKey: "registry"|"token"|"nft"|"zkVerifier" }}
 */
export function encodeTimelockAdminAction(params = {}) {
  const {
    action,
    addresses = {},
    interfaces = {},
    lang = "en",
    dispatcherInput = "",
    zkVerifierInput = "",
    genomicsRegistryInput = "",
    commitRevealRequired = false,
    commitRevealTarget = undefined,
    legacyRegistrationDisabled = false,
    legacyRegistrationDisabledTarget = undefined,
    faucetEnabledInput = true,
    faucetVoucherRequiredInput = false,
    faucetSignerInput = "",
    requireLabAttestation = false,
    requireLabAttestationTarget = undefined,
    bountyCreationPaused = false,
    bountyCreationPausedTarget = undefined,
    disputeDataIdInput = "",
    disputeBuyerInput = "",
    disputeRefundBuyer = true,
    labAttestorInput = "",
    labAttestorApproved = true,
    cancelBountyIdInput = "",
    vkJsonInput = "",
    mintToInput = "",
    mintAmountInput = "",
    rescueTargetContract = "registry",
    rescueSatelliteInput = "",
    rescueTokenInput = "",
    rescueToInput = "",
    rescueAmountInput = "",
    tokenDecimals = undefined,
    rescueTokenDecimals = undefined,
  } = params;

  const isVi = lang === "vi";
  const regIface = interfaces.registry || new ethers.Interface(REGISTRY_TIMELOCK_ABI);
  const tokIface = interfaces.token || new ethers.Interface(TOKEN_TIMELOCK_ABI);
  const nftIface = interfaces.nft || new ethers.Interface(NFT_TIMELOCK_ABI);
  const zkIface = interfaces.zkVerifier || new ethers.Interface(ZK_TIMELOCK_ABI);

  const registryAddr = addresses.registry || addresses.GenomicsRegistry || "";
  const tokenAddr = addresses.token || addresses.GenomicToken || "";
  const nftAddr = addresses.nft || addresses.GenomicNFT || "";
  const zkAddr = addresses.zkVerifier || addresses.GenomicZkVerifier || "";
  const effectiveTokenDecimals = tokenDecimals !== undefined ? tokenDecimals : rescueTokenDecimals;

  if (action === "setCapsuleDispatcher") {
    const trimmedDisp = String(dispatcherInput || "").trim();
    if (!ethers.isAddress(trimmedDisp) || trimmedDisp === ethers.ZeroAddress) {
      throw new Error(
        isVi
          ? "Địa chỉ EVM Dispatcher phải hợp lệ và khác 0x0 (chọn disableCapsuleDispatcher() để tắt về 0x0)."
          : "Invalid or zero dispatcher EVM address (select disableCapsuleDispatcher() to clear to 0x0)."
      );
    }
    return {
      target: registryAddr,
      targetKey: "registry",
      innerCalldata: regIface.encodeFunctionData("setCapsuleDispatcher", [trimmedDisp]),
    };
  }
  if (action === "disableCapsuleDispatcher") {
    return {
      target: registryAddr,
      targetKey: "registry",
      innerCalldata: regIface.encodeFunctionData("disableCapsuleDispatcher", []),
    };
  }
  if (action === "setCommitRevealRequired") {
    const targetBool = commitRevealTarget !== undefined ? Boolean(commitRevealTarget) : !Boolean(commitRevealRequired);
    return {
      target: registryAddr,
      targetKey: "registry",
      innerCalldata: regIface.encodeFunctionData("setCommitRevealRequired", [targetBool]),
    };
  }
  if (action === "setLegacyRegistrationDisabled") {
    const targetBool =
      legacyRegistrationDisabledTarget !== undefined
        ? Boolean(legacyRegistrationDisabledTarget)
        : !Boolean(legacyRegistrationDisabled);
    return {
      target: registryAddr,
      targetKey: "registry",
      innerCalldata: regIface.encodeFunctionData("setLegacyRegistrationDisabled", [targetBool]),
    };
  }
  if (action === "setZkVerifier") {
    const trimmedZk = String(zkVerifierInput || "").trim();
    if (!ethers.isAddress(trimmedZk) || trimmedZk === ethers.ZeroAddress) {
      throw new Error(
        isVi ? "Địa chỉ EVM ZK Verifier phải hợp lệ và khác 0x0." : "Invalid or zero ZK Verifier EVM address."
      );
    }
    return {
      target: registryAddr,
      targetKey: "registry",
      innerCalldata: regIface.encodeFunctionData("setZkVerifier", [trimmedZk]),
    };
  }
  if (action === "setGenomicsRegistry") {
    const trimmedReg = String(genomicsRegistryInput || registryAddr || "").trim();
    if (!ethers.isAddress(trimmedReg) || trimmedReg === ethers.ZeroAddress) {
      throw new Error(
        isVi ? "Địa chỉ EVM GenomicsRegistry phải hợp lệ và khác 0x0." : "Invalid or zero GenomicsRegistry EVM address."
      );
    }
    return {
      target: zkAddr,
      targetKey: "zkVerifier",
      innerCalldata: zkIface.encodeFunctionData("setGenomicsRegistry", [trimmedReg]),
    };
  }
  if (action === "setFaucetConfig") {
    const trimmedSigner = String(faucetSignerInput || "").trim();
    if (trimmedSigner && !ethers.isAddress(trimmedSigner)) {
      throw new Error(isVi ? "Địa chỉ EVM signer voucher không hợp lệ." : "Invalid faucet voucher signer EVM address.");
    }
    if (faucetVoucherRequiredInput && (!trimmedSigner || trimmedSigner === ethers.ZeroAddress)) {
      throw new Error(
        isVi ? "Cần địa chỉ signer voucher hợp lệ khác 0x0." : "Valid non-zero faucet voucher signer address required."
      );
    }
    return {
      target: tokenAddr,
      targetKey: "token",
      innerCalldata: tokIface.encodeFunctionData("setFaucetConfig", [
        Boolean(faucetEnabledInput),
        Boolean(faucetVoucherRequiredInput),
        trimmedSigner || ethers.ZeroAddress,
      ]),
    };
  }
  if (action === "setRequireLabAttestation") {
    const targetBool =
      requireLabAttestationTarget !== undefined ? Boolean(requireLabAttestationTarget) : !Boolean(requireLabAttestation);
    return {
      target: zkAddr,
      targetKey: "zkVerifier",
      innerCalldata: zkIface.encodeFunctionData("setRequireLabAttestation", [targetBool]),
    };
  }
  if (action === "setBountyCreationPaused") {
    const targetBool =
      bountyCreationPausedTarget !== undefined ? Boolean(bountyCreationPausedTarget) : !Boolean(bountyCreationPaused);
    return {
      target: zkAddr,
      targetKey: "zkVerifier",
      innerCalldata: zkIface.encodeFunctionData("setBountyCreationPaused", [targetBool]),
    };
  }
  if (action === "resolveEscrowDispute") {
    const rawIdStr = String(disputeDataIdInput ?? "").trim();
    if (!/^[1-9]\d*$/.test(rawIdStr)) {
      throw new Error(isVi ? "Mã dữ liệu tranh chấp phải là số nguyên dương." : "Dispute dataset ID must be a positive integer.");
    }
    const buyerAddr = String(disputeBuyerInput || "").trim();
    if (!ethers.isAddress(buyerAddr) || buyerAddr === ethers.ZeroAddress) {
      throw new Error(isVi ? "Địa chỉ người mua khiếu nại không hợp lệ." : "Invalid disputing buyer EVM address.");
    }
    return {
      target: registryAddr,
      targetKey: "registry",
      innerCalldata: regIface.encodeFunctionData("resolveEscrowDispute", [
        BigInt(rawIdStr),
        buyerAddr,
        Boolean(disputeRefundBuyer),
      ]),
    };
  }
  if (action === "setApprovedLabAttestor") {
    const labAddr = String(labAttestorInput || "").trim();
    if (!ethers.isAddress(labAddr) || labAddr === ethers.ZeroAddress) {
      throw new Error(isVi ? "Địa chỉ phòng lab chứng thực không hợp lệ." : "Invalid sequencing lab EVM address.");
    }
    return {
      target: zkAddr,
      targetKey: "zkVerifier",
      innerCalldata: zkIface.encodeFunctionData("setApprovedLabAttestor", [labAddr, Boolean(labAttestorApproved)]),
    };
  }
  if (action === "emergencyCancelBounty") {
    const rawBountyId = String(cancelBountyIdInput ?? "").trim();
    if (!/^[1-9]\d*$/.test(rawBountyId)) {
      throw new Error(isVi ? "Mã gói thưởng ZK phải là số nguyên dương." : "ZK Bounty ID must be a positive integer.");
    }
    return {
      target: zkAddr,
      targetKey: "zkVerifier",
      innerCalldata: zkIface.encodeFunctionData("emergencyCancelBounty", [BigInt(rawBountyId)]),
    };
  }
  if (action === "setupVerificationKeyV2") {
    const rawVk = String(vkJsonInput || "").trim();
    if (!rawVk) {
      throw new Error(
        isVi
          ? "Vui lòng dán nội dung verification_key.json hợp lệ (3 đầu vào công khai, IC >= 4)."
          : "Paste a valid 3-public-input snarkjs verification_key.json payload (IC.length >= 4)."
      );
    }
    let parsedVk;
    try {
      parsedVk = JSON.parse(rawVk);
    } catch {
      throw new Error(isVi ? "JSON verification_key không hợp lệ." : "Malformed verification_key.json syntax.");
    }
    const fmt = formatVerificationKeyForSolidity(parsedVk);
    return {
      target: zkAddr,
      targetKey: "zkVerifier",
      innerCalldata: zkIface.encodeFunctionData("setupVerificationKeyV2", [
        fmt.alpha,
        fmt.beta,
        fmt.gamma,
        fmt.delta,
        fmt.ic0,
        fmt.ic1,
        fmt.ic2,
        fmt.ic3,
      ]),
    };
  }
  if (action === "mint") {
    const recipient = String(mintToInput || "").trim();
    if (!ethers.isAddress(recipient) || recipient === ethers.ZeroAddress) {
      throw new Error(isVi ? "Địa chỉ nhận $GENO không hợp lệ." : "Invalid $GENO mint recipient EVM address.");
    }
    const amtStr = String(mintAmountInput ?? "").trim();
    if (!amtStr) {
      throw new Error(isVi ? "Số lượng mint $GENO phải lớn hơn 0." : "Mint amount must be greater than 0.");
    }
    let amtWei;
    try {
      amtWei = ethers.parseUnits(amtStr, 18);
    } catch {
      throw new Error(isVi ? "Số lượng mint $GENO không hợp lệ." : "Invalid $GENO mint amount.");
    }
    if (amtWei <= 0n) {
      throw new Error(isVi ? "Số lượng mint $GENO phải lớn hơn 0." : "Mint amount must be greater than 0.");
    }
    return {
      target: tokenAddr,
      targetKey: "token",
      innerCalldata: tokIface.encodeFunctionData("mint", [recipient, amtWei]),
    };
  }
  if (action === "rescueTokens") {
    const erc20Addr = String(rescueTokenInput || "").trim();
    const toAddr = String(rescueToInput || "").trim();
    if (!ethers.isAddress(erc20Addr) || erc20Addr === ethers.ZeroAddress) {
      throw new Error(isVi ? "Địa chỉ token ERC-20 cần cứu hộ không hợp lệ." : "Invalid ERC-20 token address to rescue.");
    }
    if (!ethers.isAddress(toAddr) || toAddr === ethers.ZeroAddress) {
      throw new Error(isVi ? "Địa chỉ nhận token cứu hộ không hợp lệ." : "Invalid rescue recipient EVM address.");
    }
    const amtWei = parseRescueTokenAmountWei(rescueAmountInput, effectiveTokenDecimals, isVi);
    const key = ["registry", "token", "nft", "zkVerifier"].includes(rescueTargetContract)
      ? rescueTargetContract
      : "registry";
    const targetMap = {
      registry: { target: registryAddr, iface: regIface },
      token: { target: tokenAddr, iface: tokIface },
      nft: { target: nftAddr, iface: nftIface },
      zkVerifier: { target: zkAddr, iface: zkIface },
    };
    const chosen = targetMap[key];
    return {
      target: chosen.target,
      targetKey: key,
      innerCalldata: chosen.iface.encodeFunctionData("rescueTokens", [erc20Addr, toAddr, amtWei]),
    };
  }
  if (action === "rescueSatelliteTokens") {
    const satAddr = String(rescueSatelliteInput || "").trim();
    const erc20Addr = String(rescueTokenInput || "").trim();
    const toAddr = String(rescueToInput || "").trim();
    if (!ethers.isAddress(satAddr) || satAddr === ethers.ZeroAddress) {
      throw new Error(
        isVi
          ? "Địa chỉ hợp đồng vệ tinh (MetadataStore hoặc EscrowEngine) không hợp lệ."
          : "Invalid satellite contract address (MetadataStore or EscrowEngine)."
      );
    }
    if (!ethers.isAddress(erc20Addr) || erc20Addr === ethers.ZeroAddress) {
      throw new Error(isVi ? "Địa chỉ token ERC-20 cần cứu hộ không hợp lệ." : "Invalid ERC-20 token address to rescue.");
    }
    if (!ethers.isAddress(toAddr) || toAddr === ethers.ZeroAddress) {
      throw new Error(isVi ? "Địa chỉ nhận token cứu hộ không hợp lệ." : "Invalid rescue recipient EVM address.");
    }
    const amtWei = parseRescueTokenAmountWei(rescueAmountInput, effectiveTokenDecimals, isVi);
    return {
      target: registryAddr,
      targetKey: "registry",
      innerCalldata: regIface.encodeFunctionData("rescueSatelliteTokens", [satAddr, erc20Addr, toAddr, amtWei]),
    };
  }

  throw new Error(isVi ? `Tác vụ Timelock không được hỗ trợ: ${action}` : `Unsupported Timelock action: ${action}`);
}
