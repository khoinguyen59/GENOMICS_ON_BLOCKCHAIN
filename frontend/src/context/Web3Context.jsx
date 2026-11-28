import React, { createContext, useContext, useState, useEffect, useCallback, useMemo, useRef } from "react";
import { ethers } from "ethers";
import contractAddresses from "../contracts/contractAddresses.json";
import { useLanguage } from "./LanguageContext";
import GenomicTokenABI from "../contracts/GenomicTokenABI.json";
import GenomicNFTABI from "../contracts/GenomicNFTABI.json";
import GenomicsRegistryABI from "../contracts/GenomicsRegistryABI.json";
import {
  generateAsymmetricKeyPair,
  savePersistentKeyPair,
  loadPersistentKeyPair,
  exportPublicKey,
  clearVaultMemoryCache,
} from "../../../crypto/client_crypto.js";
import {
  getPinataJwt,
  isPinataDualModeEnabled,
  setPinataDualMode,
  getKuboRpcEndpoint,
  getKuboGatewayEndpoint,
  normalizeKuboEndpoint,
  normalizeKuboGatewayEndpoint,
  stripTrailingIpfsGatewaySuffix,
  setPinataJwt as setPinataJwtStorage,
  setKuboRpcEndpoint as setKuboRpcStorage,
  setKuboGatewayEndpoint as setKuboGatewayStorage,
  isLocalRawKuboGateway,
  isLocalRawKuboRpc,
  clearLocalIpfsCache
} from "../../../ipfs/pinata_uploader.js";
import { clearKuboLocalRefsCache, isLoopbackHostname } from "../../../ipfs/kubo_client.js";
import {
  executeSerializedTx,
  formatConfiguredChainText,
  resolveIpfsRpcProbeUrls,
  resolveIpfsGatewayProbeUrls,
} from "../utils/asyncResilience";

const Web3Context = createContext(null);

function clearBlindTagSessionStorage() {
  try {
    if (typeof window === "undefined" || !window.sessionStorage) return;
    const keysToRemove = [];
    for (let i = 0; i < window.sessionStorage.length; i += 1) {
      const k = window.sessionStorage.key(i);
      if (k && k.startsWith("genochain_blind_tags_session_v1_")) {
        keysToRemove.push(k);
      }
    }
    for (const k of keysToRemove) {
      window.sessionStorage.removeItem(k);
    }
  } catch {}
}

export function isLoopbackEndpointUrl(url) {
  if (!url || typeof url !== "string") return false;
  const trimmed = url.trim();
  if (trimmed === "/ipfs-rpc" || trimmed === "/ipfs-gw") return true;
  try {
    const parsed = new URL(trimmed);
    return isLoopbackHostname(parsed.hostname);
  } catch {
    return false;
  }
}

// Configurable EVM RPC & Chain ID (C-07 / R1-L4: explicit non-empty invalid VITE_CHAIN_ID fails closed;
// falls back to baked contractAddresses.chainId ONLY when VITE_CHAIN_ID is truly unset/empty)
const CHAIN_CONFIG_RESOLVED = (() => {
  const parsePositiveChainId = (val) => {
    const str = val !== undefined && val !== null ? String(val).trim() : "";
    if (!/^[1-9]\d*$/.test(str)) return null;
    const num = Number(str);
    return Number.isSafeInteger(num) && num > 0 ? num : null;
  };
  const raw = typeof import.meta !== "undefined" ? import.meta.env?.VITE_CHAIN_ID : undefined;
  const rawTrimmed = raw !== undefined && raw !== null ? String(raw).trim() : "";
  if (rawTrimmed !== "") {
    const envParsed = parsePositiveChainId(rawTrimmed);
    return envParsed !== null ? { chainId: envParsed, valid: true } : { chainId: 0, valid: false };
  }
  const bakedParsed = parsePositiveChainId(contractAddresses?.chainId);
  if (bakedParsed !== null) return { chainId: bakedParsed, valid: true };
  return { chainId: 0, valid: false };
})();
export const HAS_VALID_CHAIN_CONFIG = CHAIN_CONFIG_RESOLVED.valid;
export const CONFIGURED_CHAIN_ID = CHAIN_CONFIG_RESOLVED.chainId;
export const BAKED_CONTRACT_CHAIN_ID = (() => {
  const str =
    contractAddresses?.chainId !== undefined && contractAddresses?.chainId !== null
      ? String(contractAddresses.chainId).trim()
      : "";
  if (!/^[1-9]\d*$/.test(str)) return 0;
  const num = Number(str);
  return Number.isSafeInteger(num) && num > 0 ? num : 0;
})();
export const IS_CHAIN_ADDRESS_MISMATCH = Boolean(
  (typeof __GENOCHAIN_CHAIN_ADDRESS_MISMATCH__ !== "undefined" && __GENOCHAIN_CHAIN_ADDRESS_MISMATCH__) ||
    (HAS_VALID_CHAIN_CONFIG && BAKED_CONTRACT_CHAIN_ID > 0 && CONFIGURED_CHAIN_ID !== BAKED_CONTRACT_CHAIN_ID)
);
const COMPILE_TIME_NON_LOCAL =
  typeof __GENOCHAIN_NON_LOCAL_CHAIN__ !== "undefined" && __GENOCHAIN_NON_LOCAL_CHAIN__;
export const CONFIGURED_RPC_URL = (() => {
  if (!HAS_VALID_CHAIN_CONFIG) return "";
  const raw = typeof import.meta !== "undefined" ? String(import.meta.env?.VITE_RPC_URL || "").trim() : "";
  if (raw) return raw;
  // Never dial or bundle 127.0.0.1:8545 on non-31337 networks when VITE_RPC_URL is unset
  return !COMPILE_TIME_NON_LOCAL && CONFIGURED_CHAIN_ID === 31337 ? "http://127.0.0.1:8545" : "";
})();
export const CONFIGURED_CHAIN_HEX = HAS_VALID_CHAIN_CONFIG ? `0x${CONFIGURED_CHAIN_ID.toString(16)}` : "";
export const CONFIGURED_CHAIN_NAME = !HAS_VALID_CHAIN_CONFIG
  ? "Unconfigured EVM Network"
  : (typeof import.meta !== "undefined" && import.meta.env?.VITE_CHAIN_NAME) ||
    (CONFIGURED_CHAIN_ID === 31337 ? "Hardhat Localhost (31337)" : `EVM Network (${CONFIGURED_CHAIN_ID})`);

function isSupportedTargetChain(chainIdHex) {
  if (!HAS_VALID_CHAIN_CONFIG || CONFIGURED_CHAIN_ID <= 0) return false;
  const num = Number(chainIdHex);
  if (num === CONFIGURED_CHAIN_ID) return true;
  // On default local dev (31337), also accept Ganache/Hardhat alias 1337 (0x539)
  if (CONFIGURED_CHAIN_ID === 31337 && (chainIdHex === "0x7a69" || chainIdHex === "0x539" || num === 1337)) {
    return true;
  }
  return false;
}

// Singleton static-network JsonRpcProvider (null when unconfigured or non-31337 chain has no VITE_RPC_URL configured)
const LOCAL_STATIC_NETWORK = HAS_VALID_CHAIN_CONFIG ? ethers.Network.from(CONFIGURED_CHAIN_ID) : null;
const LOCAL_RPC_PROVIDER =
  HAS_VALID_CHAIN_CONFIG && CONFIGURED_RPC_URL && LOCAL_STATIC_NETWORK
    ? new ethers.JsonRpcProvider(CONFIGURED_RPC_URL, LOCAL_STATIC_NETWORK, {
        staticNetwork: LOCAL_STATIC_NETWORK
      })
    : null;

export function Web3Provider({ children }) {
  const { t, lang } = useLanguage();
  const tRef = useRef(t);
  tRef.current = t;
  const langRef = useRef(lang);
  langRef.current = lang;

  // Top-Level Role Switcher: 'researcher' (Marketplace) | 'donor' (Data Provider) | 'admin' (Governance)
  const [userRole, setUserRole] = useState("researcher");

  // Sub-Navigation Tabs
  const [donorTab, setDonorTab] = useState("upload");
  const [researcherTab, setResearcherTab] = useState("catalog");
  const [viewMode, setViewMode] = useState("grid"); // 'grid' | 'table' (OpenSea/DeSci default)

  // Blockchain & Wallet State
  const [account, setAccount] = useState("");
  const [localAccountIndex, setLocalAccountIndex] = useState(null);
  const localAccountIndexRef = useRef(null);
  const connectionEpochRef = useRef(0);
  const accountRef = useRef("");
  const signerRef = useRef(null);
  const providerRef = useRef(null);
  const contractsRef = useRef(null);
  const [evmHealthStatus, setEvmHealthStatus] = useState(() => {
    if (!HAS_VALID_CHAIN_CONFIG) return "unconfigured";
    return LOCAL_RPC_PROVIDER ? "online" : "wallet_required";
  });
  const rpcOnline = evmHealthStatus === "online";
  const [wrongChain, setWrongChain] = useState(false);
  const [chainEpoch, setChainEpoch] = useState(0);
  const [genoBalance, setGenoBalance] = useState(0);
  const [contracts, setContracts] = useState(null);
  const [signer, setSigner] = useState(null);
  const [provider, setProvider] = useState(null);

  // RSA-OAEP Non-extractable Keypair
  const [researcherKeyPair, setResearcherKeyPair] = useState(null);
  const [isPubKeyRegisteredOnChain, setIsPubKeyRegisteredOnChain] = useState(false);

  // IPFS Settings & Live Health State (U-03)
  const [showIpfsSettings, setShowIpfsSettings] = useState(false);
  const [pinataJwt, setPinataJwtState] = useState(getPinataJwt() || "");
  const [kuboRpc, setKuboRpcState] = useState(getKuboRpcEndpoint() || "");
  const [kuboGateway, setKuboGatewayState] = useState(getKuboGatewayEndpoint() || "");
  const [pinataJwtInput, setPinataJwtInput] = useState(getPinataJwt() || "");
  const [pinataDualModeState, setPinataDualModeState] = useState(() => isPinataDualModeEnabled());
  const [pinataDualModeInput, setPinataDualModeInput] = useState(() => isPinataDualModeEnabled());
  const [kuboRpcInput, setKuboRpcInput] = useState(getKuboRpcEndpoint() || "");
  const [kuboGatewayInput, setKuboGatewayInput] = useState(getKuboGatewayEndpoint() || "");
  const [ipfsHealthStatus, setIpfsHealthStatus] = useState(() =>
    getKuboGatewayEndpoint() || getKuboRpcEndpoint() ? "offline" : "unconfigured"
  );

  // Explicit Local Dev Signer Confirmation Modal State (C-07)
  const [showDevSignerModal, setShowDevSignerModal] = useState(false);
  const devSignerResolverRef = useRef(null);

  // Faucet Policy & Voucher Modal State
  const [faucetEnabled, setFaucetEnabled] = useState(true);
  const [faucetVoucherRequired, setFaucetVoucherRequired] = useState(false);
  const [showFaucetVoucherModal, setShowFaucetVoucherModal] = useState(false);

  const updateIpfsSettings = useCallback((jwt, rpc, gateway, dualMode = undefined) => {
    // Validate BOTH endpoints BEFORE mutating sessionStorage so an invalid gateway URL never
    // leaves GENO_KUBO_RPC partially updated.
    const rawRpc = typeof rpc === "string" ? rpc.trim() : "";
    const normRpc = rawRpc ? normalizeKuboEndpoint(rawRpc, null) : "";
    if (rawRpc && !normRpc) {
      throw new Error("Invalid Kubo RPC URL: expected an http:// or https:// endpoint.");
    }
    if (gateway !== undefined) {
      const rawGw = typeof gateway === "string" ? gateway.trim() : "";
      if (rawGw && !normalizeKuboGatewayEndpoint(rawGw, null)) {
        throw new Error("Invalid Kubo Gateway URL: expected an http:// or https:// endpoint.");
      }
    }
    // H-01: Persist gateway FIRST, then auto-clear local raw Kubo RPC whenever a Private Gateway is configured
    const normalizedGw = gateway !== undefined ? setKuboGatewayStorage(gateway) : undefined;
    const effectiveGw = normalizedGw !== undefined ? (normalizedGw || getKuboGatewayEndpoint()) : getKuboGatewayEndpoint();
    const isPrivateGw = Boolean(effectiveGw && !isLocalRawKuboGateway(effectiveGw));
    if (isPrivateGw && (!normRpc || isLocalRawKuboRpc(normRpc))) {
      rpc = "";
    }
    const normalizedRpc = setKuboRpcStorage(rpc);
    setPinataJwtStorage(jwt);
    if (dualMode !== undefined) {
      const nextDual = !isPrivateGw && Boolean(dualMode);
      setPinataDualMode(nextDual);
      setPinataDualModeState(nextDual);
      setPinataDualModeInput(nextDual);
    }
    // U-03: Flush BOTH content cache and Kubo local refs cache when endpoint settings change
    clearLocalIpfsCache();
    clearKuboLocalRefsCache();
    const resolvedRpc = isPrivateGw
      ? (normalizedRpc || "")
      : (normalizedRpc || getKuboRpcEndpoint() || "");
    const resolvedGw = effectiveGw || "";
    setPinataJwtState(jwt);
    setKuboRpcState(resolvedRpc);
    setKuboRpcInput(resolvedRpc);
    setKuboGatewayState(resolvedGw);
    setKuboGatewayInput(resolvedGw);
    return resolvedRpc;
  }, []);

  // Toast Notification
  const [toast, setToast] = useState(null);
  const toastTimeoutRef = useRef(null);
  const manualDisconnectRef = useRef(false);

  const showToast = useCallback((message, type = "success") => {
    if (toastTimeoutRef.current) {
      clearTimeout(toastTimeoutRef.current);
    }
    setToast({ message, type });
    toastTimeoutRef.current = setTimeout(() => {
      setToast(null);
      toastTimeoutRef.current = null;
    }, 3500);
  }, []);

  const clearToast = useCallback(() => {
    if (toastTimeoutRef.current) {
      clearTimeout(toastTimeoutRef.current);
      toastTimeoutRef.current = null;
    }
    setToast(null);
  }, []);

  const buildContractBundle = useCallback((s, p) => {
    const resolvedProvider = p || LOCAL_RPC_PROVIDER;
    // F70: Fail closed on writes whenever target VITE_CHAIN_ID mismatches baked contractAddresses.json chainId
    const effectiveSigner = IS_CHAIN_ADDRESS_MISMATCH ? null : (s || null);
    const runner = effectiveSigner || resolvedProvider;
    if (!runner) return null;
    const token = new ethers.Contract(contractAddresses.GenomicToken, GenomicTokenABI, runner);
    const nft = new ethers.Contract(contractAddresses.GenomicNFT, GenomicNFTABI, runner);
    const registry = new ethers.Contract(contractAddresses.GenomicsRegistry, GenomicsRegistryABI, runner);
    return { token, nft, registry, signer: effectiveSigner, provider: resolvedProvider };
  }, []);

  // Provider & Signer Resolver (Stable ref-backed callback — zero EIP-1193 render loops)
  const getProviderAndSigner = useCallback(async () => {
    const startEpoch = connectionEpochRef.current;
    const guardSigner = (candidate) => (IS_CHAIN_ADDRESS_MISMATCH ? null : (candidate || null));
    if (localAccountIndexRef.current !== null && signerRef.current) {
      return {
        provider: providerRef.current || LOCAL_RPC_PROVIDER,
        signer: guardSigner(signerRef.current),
        epoch: startEpoch
      };
    }
    if (accountRef.current && signerRef.current) {
      return {
        provider: providerRef.current || LOCAL_RPC_PROVIDER,
        signer: guardSigner(signerRef.current),
        epoch: startEpoch
      };
    }
    if (accountRef.current && !signerRef.current && typeof window !== "undefined" && window.ethereum) {
      try {
        const [chainIdHex, accounts] = await Promise.all([
          window.ethereum.request({ method: "eth_chainId" }),
          window.ethereum.request({ method: "eth_accounts" })
        ]);
        if (connectionEpochRef.current !== startEpoch || localAccountIndexRef.current !== null) {
          return {
            provider: providerRef.current || LOCAL_RPC_PROVIDER,
            signer: guardSigner(signerRef.current),
            epoch: connectionEpochRef.current
          };
        }
        const isLocalChain = isSupportedTargetChain(chainIdHex);
        if (isLocalChain && accounts && accounts.length > 0) {
          const p = new ethers.BrowserProvider(window.ethereum);
          if (IS_CHAIN_ADDRESS_MISMATCH) {
            return { provider: p, signer: null, epoch: startEpoch };
          }
          const s = await p.getSigner();
          if (connectionEpochRef.current !== startEpoch || localAccountIndexRef.current !== null) {
            return {
              provider: providerRef.current || LOCAL_RPC_PROVIDER,
              signer: guardSigner(signerRef.current),
              epoch: connectionEpochRef.current
            };
          }
          return { provider: p, signer: guardSigner(s), epoch: startEpoch };
        }
      } catch (rpcErr) {
        console.warn(
          formatConfiguredChainText(
            "[Web3Context] Browser wallet provider failed; falling back to read-only Local Hardhat RPC:",
            CONFIGURED_CHAIN_ID,
            CONFIGURED_CHAIN_NAME
          ),
          rpcErr?.message || rpcErr
        );
      }
    }
    if (signerRef.current) {
      return {
        provider: providerRef.current || LOCAL_RPC_PROVIDER,
        signer: guardSigner(signerRef.current),
        epoch: connectionEpochRef.current
      };
    }
    return { provider: LOCAL_RPC_PROVIDER, signer: null, epoch: connectionEpochRef.current };
  }, []);

  // Contract Instances Resolver with monotonic connection-epoch guard (never overwrites newer signer)
  const getContracts = useCallback(async (explicitSigner = null, explicitProvider = null, expectedEpoch = null) => {
    const targetEpoch = expectedEpoch ?? connectionEpochRef.current;
    const guardSigner = (candidate) => (IS_CHAIN_ADDRESS_MISMATCH ? null : (candidate || null));

    if (explicitSigner) {
      const p = explicitProvider || LOCAL_RPC_PROVIDER;
      const effectiveSigner = guardSigner(explicitSigner);
      const c = buildContractBundle(effectiveSigner, p);
      if (connectionEpochRef.current !== targetEpoch) {
        return contractsRef.current || buildContractBundle(guardSigner(signerRef.current), providerRef.current || LOCAL_RPC_PROVIDER);
      }
      contractsRef.current = c;
      signerRef.current = effectiveSigner;
      providerRef.current = p;
      setContracts(c);
      setSigner(effectiveSigner);
      setProvider(p);
      return c;
    }

    const activeProvider = providerRef.current || LOCAL_RPC_PROVIDER;
    const expectedCachedSigner = guardSigner(signerRef.current);
    if (
      contractsRef.current &&
      contractsRef.current.signer === expectedCachedSigner &&
      contractsRef.current.provider === activeProvider
    ) {
      return contractsRef.current;
    }

    const resolved = await getProviderAndSigner();
    if (connectionEpochRef.current !== targetEpoch) {
      return contractsRef.current || buildContractBundle(guardSigner(signerRef.current), providerRef.current || LOCAL_RPC_PROVIDER);
    }

    const effectiveSigner = guardSigner(resolved.signer);
    const c = buildContractBundle(effectiveSigner, resolved.provider);
    if (!c) return null;

    contractsRef.current = c;
    setContracts(c);
    if (effectiveSigner !== signerRef.current) {
      signerRef.current = effectiveSigner;
      setSigner(effectiveSigner);
    }
    if (resolved.provider && resolved.provider !== providerRef.current) {
      providerRef.current = resolved.provider;
      setProvider(resolved.provider);
    }
    return c;
  }, [buildContractBundle, getProviderAndSigner]);

  // Keypair Initializer (epoch-guarded to prevent stale account key overwrite)
  const initPersistentKey = useCallback(async (acc, contractsInstance = null, expectedEpoch = null) => {
    if (!acc) return null;
    const myEpoch = expectedEpoch ?? connectionEpochRef.current;
    try {
      let kp = await loadPersistentKeyPair(acc);
      if (connectionEpochRef.current !== myEpoch || accountRef.current.toLowerCase() !== acc.toLowerCase()) {
        return null;
      }
      if (!kp) {
        kp = await generateAsymmetricKeyPair(false);
        if (connectionEpochRef.current !== myEpoch || accountRef.current.toLowerCase() !== acc.toLowerCase()) {
          return null;
        }
        await savePersistentKeyPair(acc, kp);
      }
      if (connectionEpochRef.current !== myEpoch || accountRef.current.toLowerCase() !== acc.toLowerCase()) {
        return null;
      }
      setResearcherKeyPair(kp);

      const activeContracts = contractsInstance || (await getContracts(null, null, myEpoch));
      if (activeContracts) {
        const onChainKey = await activeContracts.registry.researcherPublicKeys(acc);
        const localPubJwk = kp?.publicKey ? await exportPublicKey(kp.publicKey) : "";
        if (connectionEpochRef.current !== myEpoch || accountRef.current.toLowerCase() !== acc.toLowerCase()) {
          return null;
        }
        let matchesDeviceKey = false;
        if (onChainKey && onChainKey.trim().length > 0 && localPubJwk) {
          try {
            const onChainParsed = JSON.parse(onChainKey);
            const localParsed = JSON.parse(localPubJwk);
            matchesDeviceKey = Boolean(
              onChainParsed?.n &&
                localParsed?.n &&
                onChainParsed.n === localParsed.n &&
                onChainParsed?.e &&
                localParsed?.e &&
                onChainParsed.e === localParsed.e
            );
          } catch {
            matchesDeviceKey = onChainKey.trim() === localPubJwk.trim();
          }
        }
        setIsPubKeyRegisteredOnChain(matchesDeviceKey);
      }
      return kp;
    } catch (err) {
      console.error("Key init error:", err);
      return null;
    }
  }, [getContracts]);

  const refreshKeyVaultState = useCallback(async () => {
    const activeAcc = accountRef.current;
    if (!activeAcc) return null;
    return await initPersistentKey(activeAcc, contractsRef.current, connectionEpochRef.current);
  }, [initPersistentKey]);

  // Connect Local Hardhat Signer Directly by Account Index (#0 Admin, #1 Provider, #2 Researcher)
  const connectLocalAccount = useCallback(async (idx = 0) => {
    const myEpoch = ++connectionEpochRef.current;
    manualDisconnectRef.current = false;
    const targetIdx = typeof idx === "number" ? idx : 0;
    const prevIdx = localAccountIndexRef.current;
    // Update ref synchronously BEFORE any await so in-flight EIP-1193 handlers abort immediately
    localAccountIndexRef.current = targetIdx;
    // M-01 / R2-L4: Clear prior wallet keypair & balance state BEFORE async getSigner() when switching accounts
    if (accountRef.current && prevIdx !== targetIdx) {
      setResearcherKeyPair(null);
      setIsPubKeyRegisteredOnChain(false);
      setGenoBalance(0);
    }
    try {
      const jsonRpc = LOCAL_RPC_PROVIDER;
      if (!jsonRpc) {
        if (connectionEpochRef.current === myEpoch) {
          localAccountIndexRef.current = prevIdx;
        }
        showToast(
          langRef.current === "vi"
            ? "Chưa cấu hình VITE_RPC_URL cho mạng EVM hiện tại."
            : "No VITE_RPC_URL configured for the current EVM network.",
          "error"
        );
        return null;
      }
      const s = await jsonRpc.getSigner(targetIdx);
      if (connectionEpochRef.current !== myEpoch) return null;
      const addr = await s.getAddress();
      if (connectionEpochRef.current !== myEpoch) return null;

      if (accountRef.current && accountRef.current.toLowerCase() !== addr.toLowerCase()) {
        clearVaultMemoryCache();
        clearLocalIpfsCache();
        clearBlindTagSessionStorage();
        setResearcherKeyPair(null);
        setIsPubKeyRegisteredOnChain(false);
      }
      const effectiveSigner = IS_CHAIN_ADDRESS_MISMATCH ? null : s;
      accountRef.current = addr;
      signerRef.current = effectiveSigner;
      providerRef.current = jsonRpc;

      setLocalAccountIndex(targetIdx);
      setWrongChain(false);
      setEvmHealthStatus("online");
      setAccount(addr);
      setSigner(effectiveSigner);
      setProvider(jsonRpc);

      const c = await getContracts(effectiveSigner, jsonRpc, myEpoch);
      if (connectionEpochRef.current !== myEpoch) return null;

      if (c) {
        const balWei = await c.token.balanceOf(addr);
        if (connectionEpochRef.current !== myEpoch) return null;
        setGenoBalance(Number(ethers.formatUnits(balWei, 18)));
      }
      await initPersistentKey(addr, c, myEpoch);
      if (connectionEpochRef.current !== myEpoch) return null;
      const acctTag = formatConfiguredChainText(`Hardhat #${targetIdx}`, CONFIGURED_CHAIN_ID, CONFIGURED_CHAIN_NAME);
      showToast(`${tRef.current("walletConnectedMsg")} (${acctTag}): ${addr.substring(0, 6)}...${addr.substring(addr.length - 4)}`);
      return addr;
    } catch (err) {
      if (connectionEpochRef.current === myEpoch) {
        localAccountIndexRef.current = prevIdx;
        showToast("Local RPC connection failed: " + (err.shortMessage || err.message), "error");
      }
      return null;
    }
  }, [getContracts, initPersistentKey, showToast]);

  // Connect Wallet Action (MetaMask, or explicit DevSignerConfirmModal on localhost 31337)
  const connectWallet = useCallback(async (customIdx) => {
    if (typeof customIdx === "number") {
      return await connectLocalAccount(customIdx);
    }
    if (!HAS_VALID_CHAIN_CONFIG || CONFIGURED_CHAIN_ID <= 0) {
      showToast(
        langRef.current === "vi"
          ? "Chưa cấu hình Chain ID EVM hợp lệ (VITE_CHAIN_ID)."
          : "Invalid or missing EVM chain configuration (VITE_CHAIN_ID).",
        "error"
      );
      return null;
    }
    const myEpoch = ++connectionEpochRef.current;
    manualDisconnectRef.current = false;

    if (typeof window !== "undefined" && window.ethereum) {
      try {
        let chainIdHex = await window.ethereum.request({ method: "eth_chainId" });
        if (connectionEpochRef.current !== myEpoch) return null;
        let isLocalChain = isSupportedTargetChain(chainIdHex);
        if (!isLocalChain) {
          try {
            await window.ethereum.request({
              method: "wallet_switchEthereumChain",
              params: [{ chainId: CONFIGURED_CHAIN_HEX }]
            });
            if (connectionEpochRef.current !== myEpoch) return null;
            chainIdHex = await window.ethereum.request({ method: "eth_chainId" });
            if (connectionEpochRef.current !== myEpoch) return null;
            isLocalChain = isSupportedTargetChain(chainIdHex);
          } catch (switchErr) {
            if (switchErr?.code === 4902 && CONFIGURED_RPC_URL) {
              try {
                await window.ethereum.request({
                  method: "wallet_addEthereumChain",
                  params: [
                    {
                      chainId: CONFIGURED_CHAIN_HEX,
                      chainName: CONFIGURED_CHAIN_NAME,
                      nativeCurrency: { name: "ETH", symbol: "ETH", decimals: 18 },
                      rpcUrls: [CONFIGURED_RPC_URL]
                    }
                  ]
                });
                if (connectionEpochRef.current !== myEpoch) return null;
                isLocalChain = true;
              } catch {
                showToast(`Please add and switch to ${CONFIGURED_CHAIN_NAME} in MetaMask.`, "error");
                throw new Error(`Unsupported network. Please switch to ${CONFIGURED_CHAIN_NAME}.`);
              }
            } else {
              showToast(`Please switch MetaMask network to ${CONFIGURED_CHAIN_NAME}.`, "error");
              throw new Error(`Unsupported network. Please switch to ${CONFIGURED_CHAIN_NAME}.`);
            }
          }
        }
        if (!isLocalChain) {
          showToast(`MetaMask is on an unsupported chain. Please switch to ${CONFIGURED_CHAIN_NAME}.`, "error");
          return null;
        }
        const p = new ethers.BrowserProvider(window.ethereum);
        const accounts = await p.send("eth_requestAccounts", []);
        if (connectionEpochRef.current !== myEpoch) return null;
        if (accounts.length > 0) {
          const userAddr = accounts[0];
          // M-01 / R2-L4 / P3-01: Clear prior wallet keypair, cache, blind tags & balance strictly AFTER MetaMask returns and BEFORE async getSigner()
          if (accountRef.current && accountRef.current.toLowerCase() !== userAddr.toLowerCase()) {
            clearVaultMemoryCache();
            clearLocalIpfsCache();
            clearBlindTagSessionStorage();
            setResearcherKeyPair(null);
            setIsPubKeyRegisteredOnChain(false);
            setGenoBalance(0);
          }
          const s = await p.getSigner();
          if (connectionEpochRef.current !== myEpoch) return null;
          const effectiveSigner = IS_CHAIN_ADDRESS_MISMATCH ? null : s;
          localAccountIndexRef.current = null;
          accountRef.current = userAddr;
          signerRef.current = effectiveSigner;
          providerRef.current = p;
          setLocalAccountIndex(null);
          setWrongChain(false);
          setEvmHealthStatus("online");
          setAccount(userAddr);
          setSigner(effectiveSigner);
          setProvider(p);
          const c = await getContracts(effectiveSigner, p, myEpoch);
          if (connectionEpochRef.current !== myEpoch) return null;
          if (c) {
            const balWei = await c.token.balanceOf(userAddr);
            if (connectionEpochRef.current !== myEpoch) return null;
            setGenoBalance(Number(ethers.formatUnits(balWei, 18)));
          }
          await initPersistentKey(userAddr, c, myEpoch);
          if (connectionEpochRef.current !== myEpoch) return null;
          showToast(`${tRef.current("walletConnectedMsg")}: ${userAddr.substring(0, 6)}...${userAddr.substring(userAddr.length - 4)}`);
          return userAddr;
        }
      } catch (err) {
        if (connectionEpochRef.current === myEpoch) {
          showToast("MetaMask connection notice: " + (err.shortMessage || err.message), "error");
        }
        return null;
      }
    } else if (HAS_VALID_CHAIN_CONFIG && CONFIGURED_CHAIN_ID === 31337) {
      // C-07: Gate local Hardhat dev signer behind explicit bilingual React confirmation modal (NEVER auto-connect silently)
      return await new Promise((resolve) => {
        if (devSignerResolverRef.current) {
          try {
            devSignerResolverRef.current(null);
          } catch {}
        }
        devSignerResolverRef.current = resolve;
        setShowDevSignerModal(true);
      });
    } else {
      showToast(`Please install and unlock MetaMask to connect on ${CONFIGURED_CHAIN_NAME}.`, "error");
    }
    return null;
  }, [connectLocalAccount, getContracts, initPersistentKey, showToast]);

  const confirmDevSignerConnect = useCallback(async () => {
    setShowDevSignerModal(false);
    const resolver = devSignerResolverRef.current;
    devSignerResolverRef.current = null;
    try {
      const addr = await connectLocalAccount(1);
      resolver?.(addr);
      return addr;
    } catch {
      showToast("Please install MetaMask or start local RPC node.", "error");
      resolver?.(null);
      return null;
    }
  }, [connectLocalAccount, showToast]);

  const cancelDevSignerConnect = useCallback(() => {
    setShowDevSignerModal(false);
    const resolver = devSignerResolverRef.current;
    devSignerResolverRef.current = null;
    resolver?.(null);
  }, []);

  // Disconnect Wallet Action
  const disconnectWallet = useCallback(() => {
    ++connectionEpochRef.current;
    manualDisconnectRef.current = true;
    clearVaultMemoryCache();
    clearLocalIpfsCache();
    clearBlindTagSessionStorage();
    localAccountIndexRef.current = null;
    accountRef.current = "";
    signerRef.current = null;
    providerRef.current = null;
    contractsRef.current = null;
    setLocalAccountIndex(null);
    setWrongChain(false);
    if (!HAS_VALID_CHAIN_CONFIG) {
      setEvmHealthStatus("unconfigured");
    } else if (!LOCAL_RPC_PROVIDER) {
      setEvmHealthStatus("wallet_required");
    }
    setAccount("");
    setGenoBalance(0);
    setSigner(null);
    setProvider(null);
    setContracts(null);
    setResearcherKeyPair(null);
    setIsPubKeyRegisteredOnChain(false);
    setShowFaucetVoucherModal(false);
    showToast(tRef.current("walletDisconnectedMsg"), "info");
  }, [showToast]);

  // Refresh On-Chain Faucet Policy (open vs voucher-gated mode; epoch-guarded against stale transitions)
  const refreshFaucetPolicy = useCallback(async (explicitToken = null, expectedEpoch = null) => {
    const myEpoch = expectedEpoch ?? connectionEpochRef.current;
    try {
      const readProv = providerRef.current || LOCAL_RPC_PROVIDER;
      const tok =
        explicitToken ||
        contractsRef.current?.token ||
        (readProv ? new ethers.Contract(contractAddresses.GenomicToken, GenomicTokenABI, readProv) : null);
      if (!tok) {
        return { enabled: true, voucherRequired: false };
      }
      const [enabled, voucherReq] = await Promise.all([
        tok.faucetEnabled?.().catch(() => true),
        tok.faucetVoucherRequired?.().catch(() => false)
      ]);
      if (connectionEpochRef.current !== myEpoch) {
        return { enabled: Boolean(enabled), voucherRequired: Boolean(voucherReq), stale: true };
      }
      const isEnabled = Boolean(enabled);
      const isVoucherReq = Boolean(voucherReq);
      setFaucetEnabled(isEnabled);
      setFaucetVoucherRequired(isVoucherReq);
      if (!isEnabled || !isVoucherReq) {
        setShowFaucetVoucherModal(false);
      }
      return { enabled: isEnabled, voucherRequired: isVoucherReq };
    } catch {
      return { enabled: true, voucherRequired: false };
    }
  }, []);

  // Faucet Claim Action (supports both open 1-click faucet & Admin voucher-gated claimFaucetWithVoucher)
  const claimFaucet = useCallback(async (voucherParams = null) => {
    if (IS_CHAIN_ADDRESS_MISMATCH) {
      showToast(tRef.current("chainAddressMismatchDesc"), "error");
      return { ok: false, chainAddressMismatch: true };
    }
    const rawVoucher =
      voucherParams && typeof voucherParams === "object" && "voucher" in voucherParams
        ? voucherParams.voucher
        : voucherParams &&
            typeof voucherParams === "object" &&
            !("nativeEvent" in voucherParams) &&
            "nonce" in voucherParams &&
            "deadline" in voucherParams &&
            "signature" in voucherParams
          ? voucherParams
          : null;

    let targetAccount = account;
    if (!targetAccount) {
      targetAccount = await connectWallet();
      if (!targetAccount) return { ok: false };
    }
    const myEpoch = connectionEpochRef.current;
    const isClaimStale = () =>
      connectionEpochRef.current !== myEpoch ||
      manualDisconnectRef.current ||
      (accountRef.current && accountRef.current.toLowerCase() !== targetAccount.toLowerCase());
    try {
      const { signer: s } = await getProviderAndSigner();
      if (isClaimStale()) return { ok: false, stale: true };
      let activeSigner = s;
      if (!activeSigner) {
        if (localAccountIndexRef.current !== null && targetAccount && LOCAL_RPC_PROVIDER) {
          activeSigner = await LOCAL_RPC_PROVIDER.getSigner(targetAccount);
          if (isClaimStale()) return { ok: false, stale: true };
        } else {
          showToast(
            langRef.current === "vi"
              ? "Vui lòng kết nối ví EVM có chữ ký trước khi nhận Faucet."
              : "Please connect a wallet with an active signer before claiming Faucet.",
            "error"
          );
          return { ok: false };
        }
      }
      const tokenWithSigner = new ethers.Contract(contractAddresses.GenomicToken, GenomicTokenABI, activeSigner);
      const policy = await refreshFaucetPolicy(tokenWithSigner, myEpoch);
      if (policy?.stale || isClaimStale()) return { ok: false, stale: true };
      const isFaucetEnabled = Boolean(policy.enabled);
      const isVoucherRequired = Boolean(policy.voucherRequired);

      if (!isFaucetEnabled) {
        setShowFaucetVoucherModal(false);
        showToast(tRef.current("faucetDisabledMsg"), "error");
        return { ok: false, disabled: true };
      }

      if (isVoucherRequired) {
        if (!rawVoucher) {
          showToast(tRef.current("faucetVoucherRequiredToast"), "info");
          setShowFaucetVoucherModal(true);
          return { ok: false, voucherRequired: true };
        }
        const MAX_UINT256 = (1n << 256n) - 1n;
        const nonceStr = String(rawVoucher.nonce ?? "").trim();
        const deadlineStr = String(rawVoucher.deadline ?? "").trim();
        const sigStr = String(rawVoucher.signature ?? "").trim();
        const isValidNonce = /^\d+$/.test(nonceStr) && BigInt(nonceStr) <= MAX_UINT256;
        const isValidDeadline =
          /^\d+$/.test(deadlineStr) && BigInt(deadlineStr) > 0n && BigInt(deadlineStr) <= MAX_UINT256;
        if (!isValidNonce || !isValidDeadline || !/^0x[0-9a-fA-F]{130}$/.test(sigStr)) {
          showToast(tRef.current("faucetVoucherInvalidInput"), "error");
          return { ok: false, invalidVoucherInput: true };
        }
        showToast(tRef.current("faucetVoucherClaimingMsg"), "info");
        await executeSerializedTx(targetAccount, async () => {
          const tx = await tokenWithSigner.claimFaucetWithVoucher(
            targetAccount,
            BigInt(nonceStr),
            BigInt(deadlineStr),
            sigStr
          );
          await tx.wait();
        });
      } else {
        setShowFaucetVoucherModal(false);
        showToast(tRef.current("faucetRequestingMsg"), "info");
        await executeSerializedTx(targetAccount, async () => {
          const tx = await tokenWithSigner.faucet(targetAccount);
          await tx.wait();
        });
      }
      if (!isClaimStale()) {
        const balWei = await tokenWithSigner.balanceOf(targetAccount);
        if (!isClaimStale()) {
          setGenoBalance(Number(ethers.formatUnits(balWei, 18)));
          setShowFaucetVoucherModal(false);
          showToast(tRef.current("faucetSuccessMsg"));
        }
      }
      return { ok: true };
    } catch (err) {
      if (isClaimStale()) return { ok: false, stale: true, error: err };
      let parsedErrorName = null;
      try {
        const tokenIface = new ethers.Interface(GenomicTokenABI);
        const rawErrData =
          err?.data ||
          err?.info?.error?.data ||
          err?.error?.data ||
          (typeof err?.message === "string" ? err.message.match(/data="(0x[0-9a-fA-F]+)"/)?.[1] : null);
        if (typeof rawErrData === "string" && rawErrData.startsWith("0x")) {
          if (rawErrData.toLowerCase().startsWith("0x9ad22e0f")) {
            parsedErrorName = "FaucetCooldownActive";
          } else {
            const parsed = tokenIface.parseError(rawErrData);
            if (parsed?.name) {
              parsedErrorName = parsed.name;
            }
          }
        }
      } catch {}
      if (
        parsedErrorName === "FaucetCooldownActive" ||
        (err?.message && (err.message.includes("FaucetCooldownActive") || err.message.includes("0x9ad22e0f")))
      ) {
        showToast(tRef.current("faucetCooldownMsg"), "error");
      } else if (parsedErrorName === "FaucetVoucherRequired") {
        setFaucetVoucherRequired(true);
        setShowFaucetVoucherModal(true);
        showToast(tRef.current("faucetVoucherRequiredToast"), "info");
      } else if (parsedErrorName === "InvalidFaucetVoucher") {
        showToast(tRef.current("faucetVoucherInvalidErr"), "error");
      } else if (parsedErrorName === "FaucetVoucherExpired") {
        showToast(tRef.current("faucetVoucherExpiredErr"), "error");
      } else if (parsedErrorName === "FaucetVoucherUsed") {
        showToast(tRef.current("faucetVoucherUsedErr"), "error");
      } else if (parsedErrorName === "FaucetDisabled") {
        setFaucetEnabled(false);
        setShowFaucetVoucherModal(false);
        showToast(tRef.current("faucetDisabledMsg"), "error");
      } else {
        showToast((langRef.current === "vi" ? "Lỗi Faucet: " : "Faucet error: ") + (err.shortMessage || err.message), "error");
      }
      return { ok: false, error: err };
    }
  }, [account, connectWallet, getProviderAndSigner, refreshFaucetPolicy, showToast]);

  // Deflationary Token Burn Action
  const burnTokens = useCallback(async (amountGeno) => {
    if (IS_CHAIN_ADDRESS_MISMATCH) {
      showToast(tRef.current("chainAddressMismatchDesc"), "error");
      return;
    }
    if (!account) {
      showToast(langRef.current === "vi" ? "Vui lòng kết nối ví trước." : "Connect your wallet first.", "error");
      return;
    }
    try {
      const { signer: s } = await getProviderAndSigner();
      if (!s) throw new Error("Active signer required to burn tokens.");
      const tokenWithSigner = new ethers.Contract(contractAddresses.GenomicToken, GenomicTokenABI, s);
      const burnWei = ethers.parseUnits(amountGeno.toString(), 18);
      showToast(langRef.current === "vi" ? `Đang đốt ${amountGeno} $GENO...` : `Burning ${amountGeno} $GENO...`, "info");
      const burnAccount = account;
      await executeSerializedTx(burnAccount, async () => {
        const tx = await tokenWithSigner.burn(burnWei);
        await tx.wait();
      });
      const balWei = await tokenWithSigner.balanceOf(burnAccount);
      if (accountRef.current && accountRef.current.toLowerCase() === burnAccount.toLowerCase()) {
        setGenoBalance(Number(ethers.formatUnits(balWei, 18)));
      }
      showToast(langRef.current === "vi" ? `Đã đốt thành công ${amountGeno} $GENO!` : `Successfully burned ${amountGeno} $GENO!`);
    } catch (err) {
      showToast((langRef.current === "vi" ? "Lỗi đốt token: " : "Burn error: ") + (err.shortMessage || err.message), "error");
    }
  }, [account, getProviderAndSigner, showToast]);

  // Refresh GENO Token Balance (epoch & active-account guarded)
  const refreshBalance = useCallback(async (targetAccount) => {
    const myEpoch = connectionEpochRef.current;
    const activeAccount = targetAccount || accountRef.current;
    if (!activeAccount) return 0;
    if (accountRef.current && activeAccount.toLowerCase() !== accountRef.current.toLowerCase()) {
      return 0;
    }
    try {
      const c = contractsRef.current || (await getContracts(null, null, myEpoch));
      if (c && c.token) {
        const balWei = await c.token.balanceOf(activeAccount);
        if (
          connectionEpochRef.current !== myEpoch ||
          !accountRef.current ||
          activeAccount.toLowerCase() !== accountRef.current.toLowerCase()
        ) {
          return 0;
        }
        const balFmt = Number(ethers.formatUnits(balWei, 18));
        setGenoBalance(balFmt);
        return balFmt;
      }
    } catch (e) {
      console.warn("Refresh balance warning:", e);
    }
    return 0;
  }, [getContracts]);

  // Register Researcher Public Key on EVM (GenomicsRegistry)
  const registerPublicKeyOnChain = useCallback(async () => {
    if (IS_CHAIN_ADDRESS_MISMATCH) {
      showToast(tRef.current("chainAddressMismatchDesc"), "error");
      return false;
    }
    if (!account || !researcherKeyPair) {
      showToast(
        langRef.current === "vi"
          ? "Ví hoặc cặp khóa mã hóa chưa được khởi tạo."
          : "Wallet or encryption keypair not initialized.",
        "error"
      );
      return false;
    }
    try {
      const c = contracts || (await getContracts());
      if (!c || !c.registry) throw new Error("Registry contract unavailable");
      showToast(
        langRef.current === "vi"
          ? "Đang đăng ký khóa công khai giải mã lên EVM..."
          : "Registering encryption public key on EVM...",
        "info"
      );
      const pubKeyAccount = account;
      const pubJwk = await exportPublicKey(researcherKeyPair.publicKey);
      await executeSerializedTx(pubKeyAccount, async () => {
        const regTx = await c.registry.registerResearcherPublicKey(pubJwk);
        await regTx.wait();
      });
      if (accountRef.current && accountRef.current.toLowerCase() === pubKeyAccount.toLowerCase()) {
        setIsPubKeyRegisteredOnChain(true);
      }
      showToast(
        langRef.current === "vi"
          ? "Đã đăng ký khóa công khai lên EVM thành công!"
          : "Public key registered on EVM successfully!"
      );
      return true;
    } catch (err) {
      showToast(
        (langRef.current === "vi" ? "Đăng ký khóa công khai thất bại: " : "Public key registration failed: ") +
          (err.reason || err.message),
        "error"
      );
      return false;
    }
  }, [account, researcherKeyPair, contracts, getContracts, showToast]);

  // Initial load and MetaMask event listeners (accountsChanged, chainChanged) — mount-once effect
  useEffect(() => {
    getContracts();
    refreshFaucetPolicy();

    let alive = true;
    let healthCheckInFlight = false;
    const checkRpcHealth = async () => {
      if (healthCheckInFlight) return;
      if (!HAS_VALID_CHAIN_CONFIG) {
        if (alive) setEvmHealthStatus("unconfigured");
        return;
      }
      const activeProv = providerRef.current || LOCAL_RPC_PROVIDER;
      if (!activeProv) {
        if (alive) setEvmHealthStatus("wallet_required");
        return;
      }
      healthCheckInFlight = true;
      try {
        await activeProv.getBlockNumber();
        if (alive) setEvmHealthStatus("online");
      } catch {
        if (alive) setEvmHealthStatus("offline");
      } finally {
        healthCheckInFlight = false;
      }
    };
    checkRpcHealth();
    const healthTimer = setInterval(checkRpcHealth, 10000);

    if (typeof window === "undefined" || !window.ethereum) {
      return () => {
        alive = false;
        clearInterval(healthTimer);
      };
    }

    const handleAccountsChanged = async (accounts) => {
      if (!alive || localAccountIndexRef.current !== null) {
        return;
      }
      const myEpoch = ++connectionEpochRef.current;
      const isStale = () =>
        !alive || localAccountIndexRef.current !== null || connectionEpochRef.current !== myEpoch;

      if (!accounts || accounts.length === 0) {
        manualDisconnectRef.current = true;
        clearVaultMemoryCache();
        clearLocalIpfsCache();
        clearBlindTagSessionStorage();
        accountRef.current = "";
        signerRef.current = null;
        providerRef.current = null;
        contractsRef.current = null;
        setWrongChain(false);
        if (!HAS_VALID_CHAIN_CONFIG) {
          setEvmHealthStatus("unconfigured");
        } else if (!LOCAL_RPC_PROVIDER) {
          setEvmHealthStatus("wallet_required");
        }
        setAccount("");
        setGenoBalance(0);
        setSigner(null);
        setProvider(null);
        setContracts(null);
        setResearcherKeyPair(null);
        setIsPubKeyRegisteredOnChain(false);
        setShowFaucetVoucherModal(false);
        showToast(tRef.current("walletDisconnectedMsg"), "info");
      } else {
        const newAddr = accounts[0];
        manualDisconnectRef.current = false;
        clearVaultMemoryCache();
        clearLocalIpfsCache();
        clearBlindTagSessionStorage();
        // Immediately clear prior account signer/contracts/keypair/balance BEFORE any await so Account A can never bleed into Account B
        signerRef.current = null;
        contractsRef.current = null;
        setSigner(null);
        setContracts(null);
        setResearcherKeyPair(null);
        setIsPubKeyRegisteredOnChain(false);
        setGenoBalance(0);

        let onLocal = false;
        try {
          const cidHex = await window.ethereum.request({ method: "eth_chainId" });
          if (isStale()) return;
          onLocal = isSupportedTargetChain(cidHex);
          setWrongChain(!onLocal);
        } catch {
          if (isStale()) return;
          setWrongChain(true);
        }
        // Stop immediately on unsupported chains — clear stale account/signer/keypair/balance to prevent split-brain (M-01)
        if (!onLocal || isStale()) {
          if (!isStale()) {
            clearBlindTagSessionStorage();
            accountRef.current = "";
            signerRef.current = null;
            providerRef.current = null;
            contractsRef.current = null;
            setAccount("");
            setSigner(null);
            setProvider(null);
            setContracts(null);
            setResearcherKeyPair(null);
            setIsPubKeyRegisteredOnChain(false);
            setGenoBalance(0);
          }
          return;
        }

        let p = null;
        let s = null;
        let c = null;
        try {
          p = new ethers.BrowserProvider(window.ethereum);
          s = await p.getSigner(newAddr);
          const resolvedAddr = await s.getAddress();
          if (isStale()) return;
          if (!resolvedAddr || resolvedAddr.toLowerCase() !== newAddr.toLowerCase()) {
            throw new Error("Signer address mismatch during account transition");
          }
          const effectiveSigner = IS_CHAIN_ADDRESS_MISMATCH ? null : s;
          accountRef.current = newAddr;
          providerRef.current = p;
          signerRef.current = effectiveSigner;
          setEvmHealthStatus("online");
          setAccount(newAddr);
          setProvider(p);
          setSigner(effectiveSigner);
          c = await getContracts(effectiveSigner, p, myEpoch);
        } catch (signerErr) {
          // C-07: Atomic disconnect cleanup on signer failure (never leave zombie account with signer=null + green toast)
          if (isStale()) return;
          manualDisconnectRef.current = true;
          clearVaultMemoryCache();
          clearLocalIpfsCache();
          clearBlindTagSessionStorage();
          localAccountIndexRef.current = null;
          accountRef.current = "";
          signerRef.current = null;
          providerRef.current = null;
          contractsRef.current = null;
          setLocalAccountIndex(null);
          setWrongChain(false);
          if (!HAS_VALID_CHAIN_CONFIG) {
            setEvmHealthStatus("unconfigured");
          } else if (!LOCAL_RPC_PROVIDER) {
            setEvmHealthStatus("wallet_required");
          }
          setAccount("");
          setGenoBalance(0);
          setSigner(null);
          setProvider(null);
          setContracts(null);
          setResearcherKeyPair(null);
          setIsPubKeyRegisteredOnChain(false);
          setShowFaucetVoucherModal(false);
          showToast(
            `${tRef.current("walletSignerErrorMsg")}: ${signerErr?.shortMessage || signerErr?.message || "Signer unavailable"}`,
            "error"
          );
          return;
        }
        if (isStale()) return;

        if (c && c.token) {
          try {
            const balWei = await c.token.balanceOf(newAddr);
            if (isStale()) return;
            setGenoBalance(Number(ethers.formatUnits(balWei, 18)));
          } catch {}
        }
        if (isStale()) return;

        await initPersistentKey(newAddr, c, myEpoch);
        if (isStale()) return;
        showToast(`${tRef.current("walletConnectedMsg")}: ${newAddr.substring(0, 6)}...${newAddr.substring(newAddr.length - 4)}`);
      }
    };

    const handleChainChanged = async (newChainIdHex) => {
      // F79 / NEW-S4-03: Avoid disruptive hard page reloads on chainChanged; reset signer/cache/catalog state cleanly
      // with strict post-await epoch + manualDisconnectRef guards and a single setChainEpoch bump.
      if (!alive || localAccountIndexRef.current !== null) {
        return;
      }
      const myEpoch = ++connectionEpochRef.current;
      const onTarget = isSupportedTargetChain(newChainIdHex);
      setWrongChain(!onTarget);
      clearVaultMemoryCache();
      clearLocalIpfsCache();
      clearBlindTagSessionStorage();
      signerRef.current = null;
      providerRef.current = null;
      contractsRef.current = null;
      setSigner(null);
      setProvider(null);
      setContracts(null);
      setResearcherKeyPair(null);
      setIsPubKeyRegisteredOnChain(false);
      setGenoBalance(0);
      if (!onTarget) {
        accountRef.current = "";
        setAccount("");
        setShowFaucetVoucherModal(false);
        setChainEpoch((prev) => prev + 1);
        showToast(
          formatConfiguredChainText(tRef.current("wrongChainDesc") || "Unsupported network", CONFIGURED_CHAIN_ID, CONFIGURED_CHAIN_NAME),
          "error"
        );
        return;
      }
      try {
        const accs = await window.ethereum.request({ method: "eth_accounts" });
        if (!alive || connectionEpochRef.current !== myEpoch || localAccountIndexRef.current !== null) return;
        if (Array.isArray(accs) && accs.length > 0 && !manualDisconnectRef.current) {
          await handleAccountsChanged(accs);
          const expectedPostAcctEpoch = myEpoch + 1;
          if (
            !alive ||
            manualDisconnectRef.current ||
            localAccountIndexRef.current !== null ||
            connectionEpochRef.current !== expectedPostAcctEpoch
          ) {
            return;
          }
          await refreshFaucetPolicy(null, expectedPostAcctEpoch);
          if (
            !alive ||
            manualDisconnectRef.current ||
            localAccountIndexRef.current !== null ||
            connectionEpochRef.current !== expectedPostAcctEpoch
          ) {
            return;
          }
        } else {
          accountRef.current = "";
          setAccount("");
          setShowFaucetVoucherModal(false);
          await getContracts(null, null, myEpoch);
          if (!alive || connectionEpochRef.current !== myEpoch || localAccountIndexRef.current !== null) return;
          await refreshFaucetPolicy(null, myEpoch);
          if (!alive || connectionEpochRef.current !== myEpoch || localAccountIndexRef.current !== null) return;
        }
        setChainEpoch((prev) => prev + 1);
      } catch {
        if (!alive || connectionEpochRef.current !== myEpoch) return;
        accountRef.current = "";
        setAccount("");
        setShowFaucetVoucherModal(false);
        setChainEpoch((prev) => prev + 1);
      }
    };

    // F69: Guard EIP-1193 event subscription for minimal providers lacking .on() / .removeListener()
    const hasEthOn = typeof window.ethereum.on === "function";
    if (hasEthOn) {
      window.ethereum.on("accountsChanged", handleAccountsChanged);
      window.ethereum.on("chainChanged", handleChainChanged);
    }

    // Auto-detect existing connected accounts once on mount (only if already on Local Hardhat Chain 31337)
    const mountEpoch = connectionEpochRef.current;
    Promise.all([
      window.ethereum.request({ method: "eth_chainId" }),
      window.ethereum.request({ method: "eth_accounts" })
    ])
      .then(([chainIdHex, accs]) => {
        if (!alive || localAccountIndexRef.current !== null || connectionEpochRef.current !== mountEpoch) {
          return;
        }
        const isLocalChain = isSupportedTargetChain(chainIdHex);
        setWrongChain(!isLocalChain && Boolean(accs && accs.length > 0 && localAccountIndexRef.current === null));
        if (isLocalChain && accs && accs.length > 0 && !manualDisconnectRef.current && localAccountIndexRef.current === null) {
          handleAccountsChanged(accs);
        }
      })
      .catch(() => {});

    return () => {
      alive = false;
      clearInterval(healthTimer);
      if (hasEthOn && typeof window.ethereum?.removeListener === "function") {
        window.ethereum.removeListener("accountsChanged", handleAccountsChanged);
        window.ethereum.removeListener("chainChanged", handleChainChanged);
      }
      if (toastTimeoutRef.current) {
        clearTimeout(toastTimeoutRef.current);
      }
    };
  }, [buildContractBundle, getContracts, initPersistentKey, refreshFaucetPolicy, showToast]);

  // U-03 / R1-L3: Non-overlapping live IPFS / Private Gateway health probe (same-origin /ipfs-rpc parity,
  // zero duplicate /api/v0 prefix, AbortController on unmount, never dials loopback on non-local builds)
  useEffect(() => {
    let alive = true;
    let ipfsProbeInFlight = false;
    const effectAbortCtrl = typeof AbortController === "function" ? new AbortController() : null;
    const isBlockedNonLocalLoopback = (url) => Boolean(COMPILE_TIME_NON_LOCAL && isLoopbackEndpointUrl(url));
    const isPrivateGw = Boolean(
      kuboGateway && !isLocalRawKuboGateway(kuboGateway) && !isBlockedNonLocalLoopback(kuboGateway)
    );
    const canProbeLocalRpc = Boolean(kuboRpc && !isBlockedNonLocalLoopback(kuboRpc));
    const canProbeLocalGw = Boolean(kuboGateway && !isBlockedNonLocalLoopback(kuboGateway));

    const fetchWithProbeTimeout = async (url, init = {}) => {
      const probeCtrl = typeof AbortController === "function" ? new AbortController() : null;
      const onEffectAbort = () => probeCtrl?.abort();
      if (effectAbortCtrl?.signal?.aborted) {
        probeCtrl?.abort();
      } else {
        effectAbortCtrl?.signal?.addEventListener("abort", onEffectAbort, { once: true });
      }
      const timeoutId = setTimeout(() => probeCtrl?.abort(), 3500);
      try {
        return await fetch(url, {
          ...init,
          signal: probeCtrl ? probeCtrl.signal : AbortSignal.timeout(3500)
        });
      } finally {
        clearTimeout(timeoutId);
        effectAbortCtrl?.signal?.removeEventListener("abort", onEffectAbort);
      }
    };

    const probeIpfsHealth = async () => {
      if (ipfsProbeInFlight || !alive) return;
      if (!isPrivateGw && !canProbeLocalRpc && !canProbeLocalGw) {
        // C-03 / INV-17: Never fabricate "online" when no readable Private Gateway or Kubo endpoint is configured
        if (alive) setIpfsHealthStatus("unconfigured");
        return;
      }
      if (typeof fetch !== "function") {
        if (alive) setIpfsHealthStatus("offline");
        return;
      }
      ipfsProbeInFlight = true;
      try {
        let ok = false;
        if (isPrivateGw) {
          const healthBase = stripTrailingIpfsGatewaySuffix(kuboGateway);
          const res = await fetchWithProbeTimeout(`${healthBase}/healthz`, { method: "GET" });
          const ct = (res?.headers?.get?.("content-type") || "").toLowerCase();
          if (res && res.ok && !ct.includes("text/html")) {
            try {
              const payload = await res.json();
              ok = Boolean(
                payload &&
                typeof payload === "object" &&
                !Array.isArray(payload) &&
                (payload.status === "ok" || payload.ok === true)
              );
            } catch {
              ok = false;
            }
          }
        } else if (canProbeLocalRpc) {
          const host = window?.location?.hostname || "";
          const isBrowserLocalOrigin =
            typeof window !== "undefined" &&
            (host === "127.0.0.1" || host === "localhost" || host === "::1" || host === "[::1]");
          const candidates = resolveIpfsRpcProbeUrls(kuboRpc, {
            isBrowserLocalOrigin,
            isLocalRawKuboRpcFn: isLocalRawKuboRpc,
          });
          for (const url of candidates) {
            if (!alive) break;
            try {
              const res = await fetchWithProbeTimeout(url, { method: "POST" });
              const ct = (res?.headers?.get?.("content-type") || "").toLowerCase();
              if (res && res.ok && !ct.includes("text/html")) {
                ok = true;
                break;
              }
            } catch {}
          }
        } else if (canProbeLocalGw) {
          const host = window?.location?.hostname || "";
          const isBrowserLocalOrigin =
            typeof window !== "undefined" &&
            (host === "127.0.0.1" || host === "localhost" || host === "::1" || host === "[::1]");
          const gwCandidates = resolveIpfsGatewayProbeUrls(kuboGateway, {
            isBrowserLocalOrigin,
            isLocalRawKuboGatewayFn: isLocalRawKuboGateway,
          });
          for (const gwUrl of gwCandidates) {
            if (!alive) break;
            try {
              const res = await fetchWithProbeTimeout(gwUrl, { method: "HEAD" });
              const ct = (res?.headers?.get?.("content-type") || "").toLowerCase();
              if (res && res.ok && !ct.includes("text/html")) {
                ok = true;
                break;
              }
            } catch {}
          }
        }
        if (alive) setIpfsHealthStatus(ok ? "online" : "offline");
      } catch {
        if (alive) setIpfsHealthStatus("offline");
      } finally {
        ipfsProbeInFlight = false;
      }
    };

    probeIpfsHealth();
    const ipfsHealthTimer = setInterval(probeIpfsHealth, 15000);
    return () => {
      alive = false;
      clearInterval(ipfsHealthTimer);
      effectAbortCtrl?.abort();
    };
  }, [kuboRpc, kuboGateway]);

  const ipfsOnline = ipfsHealthStatus === "online";

  const value = useMemo(
    () => ({
      userRole,
      setUserRole,
      donorTab,
      setDonorTab,
      researcherTab,
      setResearcherTab,
      viewMode,
      setViewMode,
      account,
      genoBalance,
      setGenoBalance,
      refreshBalance,
      contracts,
      signer: IS_CHAIN_ADDRESS_MISMATCH ? null : signer,
      provider,
      getContracts,
      getProviderAndSigner,
      researcherKeyPair,
      isPubKeyRegisteredOnChain,
      registerPublicKeyOnChain,
      refreshKeyVaultState,
      ensureKeyPair: refreshKeyVaultState,
      showIpfsSettings,
      setShowIpfsSettings,
      pinataJwt,
      pinataDualMode: pinataDualModeState,
      kuboRpc,
      kuboGateway,
      updateIpfsSettings,
      pinataJwtInput,
      setPinataJwtInput,
      pinataDualModeInput,
      setPinataDualModeInput,
      kuboRpcInput,
      setKuboRpcInput,
      kuboGatewayInput,
      setKuboGatewayInput,
      toast,
      showToast,
      clearToast,
      rpcOnline,
      evmHealthStatus,
      ipfsOnline,
      ipfsHealthStatus,
      wrongChain,
      chainEpoch,
      hasValidChainConfig: HAS_VALID_CHAIN_CONFIG,
      isChainAddressMismatch: IS_CHAIN_ADDRESS_MISMATCH,
      bakedContractChainId: BAKED_CONTRACT_CHAIN_ID,
      configuredChainId: CONFIGURED_CHAIN_ID,
      configuredChainName: CONFIGURED_CHAIN_NAME,
      localAccountIndex,
      connectLocalAccount,
      connectWallet,
      showDevSignerModal,
      confirmDevSignerConnect,
      cancelDevSignerConnect,
      disconnectWallet,
      claimFaucet,
      faucetEnabled,
      faucetVoucherRequired,
      showFaucetVoucherModal,
      setShowFaucetVoucherModal,
      refreshFaucetPolicy,
      burnTokens
    }),
    [
      userRole,
      donorTab,
      researcherTab,
      viewMode,
      account,
      genoBalance,
      refreshBalance,
      contracts,
      signer,
      provider,
      getContracts,
      getProviderAndSigner,
      researcherKeyPair,
      isPubKeyRegisteredOnChain,
      registerPublicKeyOnChain,
      refreshKeyVaultState,
      showIpfsSettings,
      pinataJwt,
      pinataDualModeState,
      kuboRpc,
      kuboGateway,
      updateIpfsSettings,
      pinataJwtInput,
      pinataDualModeInput,
      kuboRpcInput,
      kuboGatewayInput,
      toast,
      showToast,
      clearToast,
      rpcOnline,
      evmHealthStatus,
      ipfsOnline,
      ipfsHealthStatus,
      wrongChain,
      chainEpoch,
      localAccountIndex,
      connectLocalAccount,
      connectWallet,
      showDevSignerModal,
      confirmDevSignerConnect,
      cancelDevSignerConnect,
      disconnectWallet,
      claimFaucet,
      faucetEnabled,
      faucetVoucherRequired,
      showFaucetVoucherModal,
      refreshFaucetPolicy,
      burnTokens
    ]
  );

  useEffect(() => {
    if (typeof window !== "undefined") {
      if (import.meta.env?.DEV) {
        window.__genoWeb3 = value;
      } else {
        delete window.__genoWeb3;
      }
    }
  }, [value]);

  return <Web3Context.Provider value={value}>{children}</Web3Context.Provider>;
}

export function useWeb3() {
  const context = useContext(Web3Context);
  if (!context) {
    throw new Error("useWeb3 must be used within a Web3Provider");
  }
  return context;
}