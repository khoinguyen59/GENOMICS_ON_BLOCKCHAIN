/**
 * @file asymmetric.js
 * @description RFC 8017 / RSA-OAEP 2048-bit asymmetric keypair generation, JWK serialization, and key encapsulation.
 * @module crypto/core/asymmetric
 */

const cryptoObj =
  typeof window !== "undefined" && window.crypto
    ? window.crypto
    : globalThis.crypto;

if (!cryptoObj || !cryptoObj.subtle) {
  throw new Error("Web Crypto API (crypto.subtle) is required but not available in this environment.");
}

/**
 * Generate an RSA-OAEP 2048-bit asymmetric keypair for Researcher access control
 * By default, private key is NON-EXTRACTABLE for maximum browser security!
 * @param {boolean} [isExtractable=false] Whether private key can be exported
 * @returns {Promise<CryptoKeyPair>}
 */
export async function generateAsymmetricKeyPair(isExtractable = false) {
  if (typeof isExtractable !== "boolean") {
    throw new TypeError("generateAsymmetricKeyPair: isExtractable must be a boolean.");
  }
  return await cryptoObj.subtle.generateKey(
    {
      name: "RSA-OAEP",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]), // 65537
      hash: "SHA-256",
    },
    isExtractable, // privateKey extractability: false by default!
    ["encrypt", "decrypt"]
  );
}

/**
 * Export an RSA public key to JSON Web Key (JWK) string
 * Note: publicKey is always extractable per W3C specification!
 * @param {CryptoKey} publicKey 
 * @returns {Promise<string>} JSON string representation of JWK
 */
export async function exportPublicKey(publicKey) {
  const jwk = await cryptoObj.subtle.exportKey("jwk", publicKey);
  return JSON.stringify(jwk);
}

function decodeBase64ToBytes(b64) {
  const clean = b64.replace(/\s+/g, "");
  if (!clean || !/^[A-Za-z0-9+/]+={0,2}$/.test(clean) || clean.length % 4 !== 0) {
    throw new Error("Invalid public key: malformed Base64 SPKI PEM payload.");
  }
  if (typeof atob === "function") {
    const bin = atob(clean);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }
  if (typeof Buffer !== "undefined") {
    return new Uint8Array(Buffer.from(clean, "base64"));
  }
  throw new Error("Base64 decoding is unavailable in this runtime.");
}

const MIN_RSA_MODULUS_BITS = 2048;
const MAX_RSA_MODULUS_BITS = 4096;
const MIN_RSA_PUBLIC_EXPONENT = 65537n;
const MAX_RSA_PUBLIC_EXPONENT = 0xffffffffn;
const MAX_JWK_CHARS = 16384;
const MAX_PEM_CHARS = 4096;
const MAX_SPKI_DER_BYTES = 768;

function decodeBase64UrlToBytes(b64u, label = "base64url") {
  if (typeof b64u !== "string" || b64u.length === 0 || !/^[A-Za-z0-9_-]+$/.test(b64u)) {
    throw new Error(`Invalid RSA JWK: malformed ${label} component.`);
  }
  const b64 = b64u.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (b64u.length % 4)) % 4);
  return decodeBase64ToBytes(b64);
}

function bytesToUnsignedBigInt(bytes) {
  let acc = 0n;
  for (let i = 0; i < bytes.length; i++) {
    acc = (acc << 8n) | BigInt(bytes[i]);
  }
  return acc;
}

function bitLengthBigInt(n) {
  if (n <= 0n) return 0;
  return n.toString(2).length;
}

function assertStrongRsaJwkPreImport(jwk, role = "public") {
  if (!jwk || typeof jwk !== "object" || Array.isArray(jwk)) {
    throw new Error(`Invalid ${role} key: JWK payload must be a JSON object.`);
  }
  if (jwk.kty !== undefined && String(jwk.kty).toUpperCase() !== "RSA") {
    throw new Error(`Invalid RSA ${role} key: unsupported JWK kty '${jwk.kty}'.`);
  }
  if (typeof jwk.n !== "string" || typeof jwk.e !== "string") {
    throw new Error(`Invalid RSA ${role} key: JWK must include string 'n' and 'e' parameters.`);
  }
  if (jwk.n.length > 1024 || jwk.e.length > 32) {
    throw new Error(`Oversized RSA ${role} JWK parameters rejected (modulus cap ${MAX_RSA_MODULUS_BITS} bits).`);
  }
  const nBytes = decodeBase64UrlToBytes(jwk.n, "modulus 'n'");
  const eBytes = decodeBase64UrlToBytes(jwk.e, "public exponent 'e'");
  if (nBytes.length > MAX_RSA_MODULUS_BITS / 8 + 1) {
    throw new Error(`Oversized RSA ${role} key rejected: modulus exceeds ${MAX_RSA_MODULUS_BITS}-bit cap.`);
  }
  if (eBytes.length === 0 || eBytes.length > 8) {
    throw new Error(`Weak or abnormal RSA ${role} key rejected: invalid public exponent length.`);
  }
  const nBits = bitLengthBigInt(bytesToUnsignedBigInt(nBytes));
  if (nBits < MIN_RSA_MODULUS_BITS || nBits > MAX_RSA_MODULUS_BITS) {
    throw new Error(
      `Unsupported RSA ${role} key rejected: modulusLength=${nBits} bits outside allowed [${MIN_RSA_MODULUS_BITS}, ${MAX_RSA_MODULUS_BITS}] range.`
    );
  }
  const eVal = bytesToUnsignedBigInt(eBytes);
  if (eVal < MIN_RSA_PUBLIC_EXPONENT || eVal > MAX_RSA_PUBLIC_EXPONENT || (eVal & 1n) === 0n) {
    throw new Error(
      `Weak or invalid RSA ${role} key rejected: public exponent e=${eVal.toString()} must be an odd integer in [${MIN_RSA_PUBLIC_EXPONENT}, ${MAX_RSA_PUBLIC_EXPONENT}].`
    );
  }
}

function assertStrongRsaKey(key, role = "public") {
  if (!key || typeof key !== "object" || !key.algorithm) {
    throw new Error(`Invalid RSA ${role} key: expected WebCrypto RSA-OAEP CryptoKey.`);
  }
  const algName = String(key.algorithm.name || "").toUpperCase();
  if (algName !== "RSA-OAEP") {
    throw new Error(`Invalid RSA ${role} key: expected RSA-OAEP algorithm, got '${algName || "unknown"}'.`);
  }
  const bits = Number(key.algorithm.modulusLength || 0);
  if (!Number.isInteger(bits) || bits < MIN_RSA_MODULUS_BITS || bits > MAX_RSA_MODULUS_BITS) {
    throw new Error(
      `Unsupported RSA ${role} key rejected: modulusLength=${bits || "unknown"} bits outside allowed [${MIN_RSA_MODULUS_BITS}, ${MAX_RSA_MODULUS_BITS}] range.`
    );
  }
  const pe = key.algorithm.publicExponent;
  if (!(pe instanceof Uint8Array) || pe.length === 0 || pe.length > 8) {
    throw new Error(`Weak or invalid RSA ${role} key rejected: missing or abnormal publicExponent.`);
  }
  const eVal = bytesToUnsignedBigInt(pe);
  if (eVal < MIN_RSA_PUBLIC_EXPONENT || eVal > MAX_RSA_PUBLIC_EXPONENT || (eVal & 1n) === 0n) {
    throw new Error(
      `Weak or invalid RSA ${role} key rejected: public exponent e=${eVal.toString()} must be an odd integer in [${MIN_RSA_PUBLIC_EXPONENT}, ${MAX_RSA_PUBLIC_EXPONENT}].`
    );
  }
  return key;
}

export function assertStrongRsaPublicKey(pubKey) {
  return assertStrongRsaKey(pubKey, "public");
}

export function assertStrongRsaPrivateKey(privKey) {
  return assertStrongRsaKey(privKey, "private");
}

/**
 * Import an RSA-OAEP ([2048, 4096]-bit, odd e >= 65537) public key from a JWK JSON string/object
 * OR an SPKI PEM string (-----BEGIN PUBLIC KEY-----...-----END PUBLIC KEY-----).
 * @param {string|Object} keyData
 * @returns {Promise<CryptoKey>}
 */
export async function importPublicKey(keyData) {
  if (!keyData) {
    throw new Error("Invalid public key: empty key data.");
  }
  if (typeof keyData === "string") {
    const trimmed = keyData.trim();
    if (!trimmed) {
      throw new Error("Invalid public key: empty key data.");
    }
    if (trimmed.includes("-----BEGIN PUBLIC KEY-----")) {
      if (trimmed.length > MAX_PEM_CHARS) {
        throw new Error(`Oversized SPKI PEM public key rejected (max ${MAX_PEM_CHARS} chars).`);
      }
      const match = trimmed.match(/^-----BEGIN PUBLIC KEY-----([\s\S]*?)-----END PUBLIC KEY-----$/);
      if (!match || !match[1] || match[1].includes("-----")) {
        throw new Error("Invalid public key: malformed or incomplete SPKI PEM block.");
      }
      const derBytes = decodeBase64ToBytes(match[1]);
      if (derBytes.length > MAX_SPKI_DER_BYTES) {
        throw new Error(`Oversized SPKI DER public key rejected (max ${MAX_SPKI_DER_BYTES} bytes).`);
      }
      const imported = await cryptoObj.subtle.importKey(
        "spki",
        derBytes,
        {
          name: "RSA-OAEP",
          hash: "SHA-256",
        },
        true,
        ["encrypt"]
      );
      return assertStrongRsaPublicKey(imported);
    }
    if (trimmed.length > MAX_JWK_CHARS) {
      throw new Error(`Oversized JWK public key rejected (max ${MAX_JWK_CHARS} chars).`);
    }
    let jwk;
    try {
      jwk = JSON.parse(trimmed);
    } catch {
      throw new Error("Invalid public key: expected JWK JSON or SPKI PEM (-----BEGIN PUBLIC KEY-----).");
    }
    assertStrongRsaJwkPreImport(jwk, "public");
    const imported = await cryptoObj.subtle.importKey(
      "jwk",
      jwk,
      {
        name: "RSA-OAEP",
        hash: "SHA-256",
      },
      true,
      ["encrypt"]
    );
    return assertStrongRsaPublicKey(imported);
  }
  if (typeof keyData !== "object" || Array.isArray(keyData)) {
    throw new Error("Invalid public key: expected JWK object/JSON string or SPKI PEM string.");
  }
  assertStrongRsaJwkPreImport(keyData, "public");
  const imported = await cryptoObj.subtle.importKey(
    "jwk",
    keyData,
    {
      name: "RSA-OAEP",
      hash: "SHA-256",
    },
    true,
    ["encrypt"]
  );
  return assertStrongRsaPublicKey(imported);
}

/**
 * Export an RSA private key to JSON Web Key (JWK) string (only works if key is extractable)
 * @param {CryptoKey} privateKey 
 * @returns {Promise<string>}
 */
export async function exportPrivateKey(privateKey) {
  const jwk = await cryptoObj.subtle.exportKey("jwk", privateKey);
  return JSON.stringify(jwk);
}

/**
 * Import an RSA ([2048, 4096]-bit, odd e >= 65537) private key from a JWK JSON string or object
 * @param {string|Object} jwkData
 * @returns {Promise<CryptoKey>}
 */
export async function importPrivateKey(jwkData) {
  if (!jwkData) {
    throw new Error("Invalid private key: empty key data.");
  }
  let jwk = jwkData;
  if (typeof jwkData === "string") {
    const trimmed = jwkData.trim();
    if (trimmed.length > MAX_JWK_CHARS) {
      throw new Error(`Oversized JWK private key rejected (max ${MAX_JWK_CHARS} chars).`);
    }
    try {
      jwk = JSON.parse(trimmed);
    } catch {
      throw new Error("Invalid private key: malformed JWK JSON payload.");
    }
  }
  assertStrongRsaJwkPreImport(jwk, "private");
  const imported = await cryptoObj.subtle.importKey(
    "jwk",
    jwk,
    {
      name: "RSA-OAEP",
      hash: "SHA-256",
    },
    false, // import as non-extractable
    ["decrypt"]
  );
  return assertStrongRsaPrivateKey(imported);
}

const CAPSULE_MAC_KEY_DOMAIN_PREFIX = new TextEncoder().encode("GENOCHAIN-CAPSULE-MAC-KEY-V1:");

function buildCapsuleAuthContext(version, algorithm, owner, recipient, timestamp) {
  return JSON.stringify([
    "GENOCHAIN-CAPSULE-V2",
    String(version ?? "").trim(),
    String(algorithm ?? "").trim(),
    String(owner ?? "").trim().toLowerCase(),
    String(recipient ?? "").trim().toLowerCase(),
    String(timestamp ?? "").trim(),
  ]);
}

function buildCapsuleEnvelopeMacInput({
  version,
  algorithm,
  owner,
  recipient,
  timestamp,
  keyCipher,
  summaryKeyCipher = "",
}) {
  const cleanKey = String(keyCipher ?? "").trim().replace(/^0x/i, "").toLowerCase();
  const cleanSum = String(summaryKeyCipher ?? "").trim().replace(/^0x/i, "").toLowerCase();
  return new TextEncoder().encode(
    JSON.stringify([
      "GENOCHAIN-CAPSULE-V2",
      String(version ?? "").trim(),
      String(algorithm ?? "").trim(),
      String(owner ?? "").trim().toLowerCase(),
      String(recipient ?? "").trim().toLowerCase(),
      String(timestamp ?? "").trim(),
      cleanKey,
      cleanSum,
    ])
  );
}

async function verifyCapsuleEnvelopeMac(rawKeyBytes, fields, envelopeMacHex) {
  if (typeof envelopeMacHex !== "string" || !/^[0-9a-fA-F]{64}$/.test(envelopeMacHex.trim())) {
    throw new Error("Invalid key capsule: missing or malformed envelopeMac authentication tag.");
  }
  const cleanMac = envelopeMacHex.trim().toLowerCase();
  const macBytes = new Uint8Array(cleanMac.match(/.{1,2}/g).map((b) => parseInt(b, 16)));
  // Derive a domain-separated HMAC subkey instead of reusing the raw AES-256-GCM DEK directly across primitives
  const kdfInput = new Uint8Array(CAPSULE_MAC_KEY_DOMAIN_PREFIX.length + rawKeyBytes.length);
  kdfInput.set(CAPSULE_MAC_KEY_DOMAIN_PREFIX, 0);
  kdfInput.set(rawKeyBytes, CAPSULE_MAC_KEY_DOMAIN_PREFIX.length);
  let macKeyBytes = null;
  try {
    const derivedBuf = await cryptoObj.subtle.digest("SHA-256", kdfInput);
    macKeyBytes = new Uint8Array(derivedBuf);
    const hmacKey = await cryptoObj.subtle.importKey(
      "raw",
      macKeyBytes,
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["verify"]
    );
    const msgBytes = buildCapsuleEnvelopeMacInput(fields);
    const ok = await cryptoObj.subtle.verify("HMAC", hmacKey, macBytes, msgBytes);
    if (!ok) {
      throw new Error("Key capsule authentication failed: envelope metadata or wrapped keys were tampered.");
    }
  } finally {
    kdfInput.fill(0);
    if (macKeyBytes) macKeyBytes.fill(0);
  }
}

async function sha256HexUtf8(str) {
  const digest = await cryptoObj.subtle.digest("SHA-256", new TextEncoder().encode(String(str)));
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Package an Ephemeral Key Capsule by encrypting the AES key (and optional summaryKeyHex) with the
 * recipient's RSA-OAEP public key, cryptographically authenticating all envelope metadata
 * (version, algorithm, owner, recipient, timestamp, and summaryKeyCipher hash) inside the
 * RFC 8017 RSA-OAEP label (zero extra JSON envelope keys, IND-CCA2 downgrade-proof).
 * @param {string|CryptoKey|Uint8Array|ArrayBuffer|ArrayBufferView} aesKey Symmetric AES key (hex string, CryptoKey, or 32-byte binary)
 * @param {CryptoKey|string} recipientPublicKey Researcher's RSA-OAEP public key
 * @param {string} recipientAddress Recipient Ethereum wallet address
 * @param {string} dataOwnerAddress Data Owner Ethereum wallet address
 * @param {Object|null} [extraOptions=null] Optional extra keys to encapsulate (e.g., { summaryKeyHex })
 * @returns {Promise<string>} Serialized JSON Capsule containing real authenticated asymmetric ciphertext
 */
export async function packageKeyCapsule(
  aesKey,
  recipientPublicKey,
  recipientAddress,
  dataOwnerAddress,
  extraOptions = null
) {
  let pubKey = recipientPublicKey;
  if (
    typeof pubKey === "string" ||
    (pubKey && typeof pubKey === "object" && !pubKey.algorithm && ("kty" in pubKey || "n" in pubKey))
  ) {
    pubKey = await importPublicKey(pubKey);
  } else {
    pubKey = assertStrongRsaPublicKey(pubKey);
  }

  let rawKeyBytes;
  let ownedRawKey = false;
  if (typeof aesKey === "string") {
    const cleanHex = aesKey.trim().replace(/^0x/i, "");
    if (!/^[0-9a-fA-F]{64}$/.test(cleanHex)) {
      throw new Error("Invalid AES-256 key hex: raw key length must be exactly 32 bytes (64 hexadecimal characters).");
    }
    rawKeyBytes = new Uint8Array(
      cleanHex.match(/.{1,2}/g).map((byte) => parseInt(byte, 16))
    );
    ownedRawKey = true;
  } else if (aesKey instanceof Uint8Array || ArrayBuffer.isView(aesKey)) {
    rawKeyBytes = new Uint8Array(aesKey.buffer, aesKey.byteOffset, aesKey.byteLength);
    ownedRawKey = false;
  } else if (aesKey instanceof ArrayBuffer) {
    rawKeyBytes = new Uint8Array(aesKey);
    ownedRawKey = false;
  } else if (aesKey && typeof aesKey === "object" && aesKey.type === "secret") {
    const rawBuffer = await cryptoObj.subtle.exportKey("raw", aesKey);
    rawKeyBytes = new Uint8Array(rawBuffer);
    ownedRawKey = true;
  } else {
    throw new TypeError("Invalid AES key: expected 64-char hex string, CryptoKey, Uint8Array, ArrayBuffer, or ArrayBufferView.");
  }

  const modulusBits = Number(pubKey?.algorithm?.modulusLength || MIN_RSA_MODULUS_BITS);
  const version = "GENO-ASYM-RSA-OAEP-v2";
  const algorithm = `RSA-OAEP-${modulusBits}/SHA-256`;
  const ownerStr = String(dataOwnerAddress ?? "");
  const recipientStr = String(recipientAddress ?? "");
  const timestamp = Date.now();
  const authCtx = buildCapsuleAuthContext(version, algorithm, ownerStr, recipientStr, timestamp);
  const summaryLabel = new TextEncoder().encode(`${authCtx}|summary`);

  const payload = {
    version,
    algorithm,
    owner: ownerStr,
    recipient: recipientStr,
    keyCipher: "",
    timestamp,
  };

  try {
    if (rawKeyBytes.length !== 32) {
      throw new Error(`Invalid AES key: raw key length must be exactly 32 bytes (256 bits), got ${rawKeyBytes.length}`);
    }

    // Encrypt optional summaryKeyHex FIRST so its exact ciphertext digest is bound into keyCipher's RSA-OAEP label
    let summaryCipherTag = "none";
    if (extraOptions && typeof extraOptions.summaryKeyHex === "string" && extraOptions.summaryKeyHex.trim().length > 0) {
      const cleanSummaryHex = extraOptions.summaryKeyHex.trim().replace(/^0x/i, "");
      if (!/^[0-9a-fA-F]{64}$/.test(cleanSummaryHex)) {
        throw new Error("Invalid summary AES key: summaryKeyHex must be exactly 64 hex characters (256 bits).");
      }
      const summaryKeyBytes = new Uint8Array(
        cleanSummaryHex.match(/.{1,2}/g).map((byte) => parseInt(byte, 16))
      );
      try {
        const encSummaryBuf = await cryptoObj.subtle.encrypt(
          { name: "RSA-OAEP", label: summaryLabel },
          pubKey,
          summaryKeyBytes
        );
        payload.summaryKeyCipher = Array.from(new Uint8Array(encSummaryBuf))
          .map((b) => b.toString(16).padStart(2, "0"))
          .join("");
        summaryCipherTag = await sha256HexUtf8(payload.summaryKeyCipher);
      } finally {
        summaryKeyBytes.fill(0);
      }
    }

    // Real Asymmetric Encryption of the 32-byte AES key with full envelope-bound RSA-OAEP label
    const rawLabel = new TextEncoder().encode(`${authCtx}|raw|${summaryCipherTag}`);
    const encryptedKeyBuffer = await cryptoObj.subtle.encrypt(
      { name: "RSA-OAEP", label: rawLabel },
      pubKey,
      rawKeyBytes
    );

    payload.keyCipher = Array.from(new Uint8Array(encryptedKeyBuffer))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  } finally {
    if (ownedRawKey && rawKeyBytes instanceof Uint8Array) {
      rawKeyBytes.fill(0);
    }
  }

  return JSON.stringify(payload);
}

/**
 * Decrypt an Ephemeral Key Capsule using the recipient's RSA-OAEP private key
 * (Works seamlessly with non-extractable private CryptoKey!)
 * Verifies RSA-OAEP envelope labels (native capsules) or HMAC-SHA256 envelopeMac (Python dispatcher capsules).
 * @param {string|Object} capsuleJson Capsule JSON string or object
 * @param {CryptoKey|string} recipientPrivateKey Researcher's private key
 * @param {Object} [options] Optional controls (`{ allowLegacyUnauthenticated?: boolean }`)
 * @returns {Promise<{ keyHex: string, activeKey: CryptoKey, summaryKeyHex: string|null, envelopeAuthenticated: boolean }>}
 */
export async function decryptKeyCapsule(capsuleJson, recipientPrivateKey, options = {}) {
  const safeOptions = options && typeof options === "object" ? options : {};
  if (!capsuleJson) {
    throw new Error("Invalid key capsule: empty capsule payload.");
  }
  let capsule;
  try {
    capsule = typeof capsuleJson === "string" ? JSON.parse(capsuleJson) : capsuleJson;
  } catch {
    throw new Error("Invalid key capsule: malformed JSON format.");
  }

  if (!capsule || typeof capsule !== "object" || Array.isArray(capsule) || !capsule.keyCipher || typeof capsule.keyCipher !== "string") {
    throw new Error("Invalid key capsule: missing or invalid keyCipher field.");
  }

  const authMode = capsule.authMode;
  const hasEnvelopeMac = capsule.envelopeMac !== undefined && capsule.envelopeMac !== null && capsule.envelopeMac !== "";
  let useOaepLabel = true;
  let verifyEnvelopeMac = false;

  if (authMode === "hmac-v1" || (authMode === undefined && hasEnvelopeMac)) {
    useOaepLabel = false;
    verifyEnvelopeMac = true;
  } else if (authMode === "oaep-label-hmac-v1") {
    useOaepLabel = true;
    verifyEnvelopeMac = true;
  } else if (authMode !== undefined) {
    throw new Error(`Invalid key capsule: unsupported authMode '${String(authMode)}'.`);
  }

  let privKey = recipientPrivateKey;
  if (
    typeof privKey === "string" ||
    (privKey && typeof privKey === "object" && !privKey.algorithm && ("kty" in privKey || "d" in privKey || "n" in privKey))
  ) {
    privKey = await importPrivateKey(privKey);
  } else {
    privKey = assertStrongRsaPrivateKey(privKey);
  }

  const cleanHex = capsule.keyCipher.trim().replace(/^0x/i, "");
  if (
    cleanHex.length < 512 ||
    cleanHex.length % 2 !== 0 ||
    !/^[0-9a-fA-F]+$/.test(cleanHex) ||
    /^0+$/.test(cleanHex)
  ) {
    throw new Error("Invalid key capsule: keyCipher must be exactly 512 hex characters for RSA-2048 modulus (or >= 512 non-zero even hex chars per RFC 8017 PKCS #1 v2.2).");
  }

  const matches = cleanHex.match(/.{1,2}/g);
  if (!matches) {
    throw new Error("Invalid key capsule: keyCipher is empty or not valid hex.");
  }

  const cipherBytes = new Uint8Array(
    matches.map((byte) => parseInt(byte, 16))
  );

  const authCtx = useOaepLabel
    ? buildCapsuleAuthContext(
        capsule.version,
        capsule.algorithm,
        capsule.owner,
        capsule.recipient,
        capsule.timestamp
      )
    : "";
  const cleanSummaryCipherForTag =
    typeof capsule.summaryKeyCipher === "string" && capsule.summaryKeyCipher.trim().length > 0
      ? capsule.summaryKeyCipher.trim().replace(/^0x/i, "").toLowerCase()
      : "";
  const summaryCipherTag =
    useOaepLabel && authMode === undefined
      ? cleanSummaryCipherForTag
        ? await sha256HexUtf8(cleanSummaryCipherForTag)
        : "none"
      : "";
  const rawDecryptAlg = useOaepLabel
    ? {
        name: "RSA-OAEP",
        label: new TextEncoder().encode(
          authMode === "oaep-label-hmac-v1" ? `${authCtx}|raw` : `${authCtx}|raw|${summaryCipherTag}`
        ),
      }
    : { name: "RSA-OAEP" };
  let summaryDecryptAlg = useOaepLabel
    ? { name: "RSA-OAEP", label: new TextEncoder().encode(`${authCtx}|summary`) }
    : { name: "RSA-OAEP" };

  // Decrypt ciphertext using recipient's private key (strictly verifying envelope-bound OAEP label by default)
  let decryptedRawBuffer;
  let usedLegacyUnauthenticated = false;
  try {
    decryptedRawBuffer = await cryptoObj.subtle.decrypt(
      rawDecryptAlg,
      privKey,
      cipherBytes
    );
  } catch (err) {
    if (useOaepLabel && !verifyEnvelopeMac && safeOptions.allowLegacyUnauthenticated === true) {
      decryptedRawBuffer = await cryptoObj.subtle.decrypt(
        { name: "RSA-OAEP" },
        privKey,
        cipherBytes
      );
      summaryDecryptAlg = { name: "RSA-OAEP" };
      usedLegacyUnauthenticated = true;
    } else {
      throw err;
    }
  }

  const includeKeyHex = safeOptions.includeKeyHex !== false;
  const decryptedRawView = new Uint8Array(decryptedRawBuffer);
  let keyHex = null;
  let activeKey = null;
  try {
    if (decryptedRawView.length !== 32) {
      throw new Error(`Invalid key capsule: decrypted key must be 32 bytes (256 bits), got ${decryptedRawView.length} bytes.`);
    }
    if (verifyEnvelopeMac) {
      await verifyCapsuleEnvelopeMac(decryptedRawView, capsule, capsule.envelopeMac);
    }
    activeKey = await cryptoObj.subtle.importKey(
      "raw",
      decryptedRawView,
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"]
    );
    if (includeKeyHex) {
      keyHex = Array.from(decryptedRawView)
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");
    }
  } finally {
    decryptedRawView.fill(0);
  }

  let summaryKeyHex = null;
  let summaryActiveKey = null;
  if (
    capsule.summaryKeyCipher !== undefined &&
    capsule.summaryKeyCipher !== null &&
    capsule.summaryKeyCipher !== ""
  ) {
    if (typeof capsule.summaryKeyCipher !== "string") {
      throw new Error("Invalid key capsule: summaryKeyCipher must be a valid hex string.");
    }
    const cleanSumHex = capsule.summaryKeyCipher.trim().replace(/^0x/i, "");
    if (
      cleanSumHex.length < 512 ||
      cleanSumHex.length % 2 !== 0 ||
      !/^[0-9a-fA-F]+$/.test(cleanSumHex) ||
      /^0+$/.test(cleanSumHex)
    ) {
      throw new Error(
        "Invalid key capsule: summaryKeyCipher must be valid non-zero RSA-OAEP hex ciphertext (>= 512 hex chars)."
      );
    }
    const sumMatches = cleanSumHex.match(/.{1,2}/g);
    const sumCipherBytes = new Uint8Array(sumMatches.map((byte) => parseInt(byte, 16)));
    const decryptedSummaryBuf = await cryptoObj.subtle.decrypt(
      summaryDecryptAlg,
      privKey,
      sumCipherBytes
    );
    const decryptedSummaryView = new Uint8Array(decryptedSummaryBuf);
    try {
      if (decryptedSummaryView.length !== 32) {
        throw new Error(
          `Invalid key capsule: decrypted summaryKeyCipher must be 32 bytes (64 hex chars), got ${decryptedSummaryView.length} bytes.`
        );
      }
      summaryActiveKey = await cryptoObj.subtle.importKey(
        "raw",
        decryptedSummaryView,
        { name: "AES-GCM", length: 256 },
        false,
        ["decrypt"]
      );
      if (includeKeyHex) {
        summaryKeyHex = Array.from(decryptedSummaryView)
          .map((b) => b.toString(16).padStart(2, "0"))
          .join("");
      }
    } finally {
      decryptedSummaryView.fill(0);
    }
  }

  return {
    keyHex,
    activeKey,
    summaryKeyHex,
    summaryActiveKey,
    envelopeAuthenticated: !usedLegacyUnauthenticated,
  };
}

/**
 * PRIV-03: Encrypt a private cohort blind-tag search key (`cohortSalt`) under an authorized
 * researcher's RSA-OAEP-2048 public key so the researcher can compute blinded search tags
 * client-side on another browser/device without exposing raw traits over RPC.
 */
export async function packageCohortSearchKeyEnvelope(cohortSalt, recipientPublicKey, metadata = {}) {
  if (typeof cohortSalt !== "string" || cohortSalt.trim().length === 0 || cohortSalt.trim().length > 190) {
    throw new Error("Invalid cohortSalt: expected non-empty string (<= 190 UTF-8 chars for RSA-OAEP-2048).");
  }
  const safeMeta = metadata && typeof metadata === "object" && !Array.isArray(metadata) ? metadata : {};
  let pubKey = recipientPublicKey;
  if (
    typeof pubKey === "string" ||
    (pubKey && typeof pubKey === "object" && !pubKey.algorithm && ("kty" in pubKey || "n" in pubKey))
  ) {
    pubKey = await importPublicKey(pubKey);
  } else {
    pubKey = assertStrongRsaPublicKey(pubKey);
  }
  const cleanSaltBytes = new TextEncoder().encode(cohortSalt.trim());
  if (cleanSaltBytes.length === 0 || cleanSaltBytes.length > 190) {
    throw new Error("Invalid cohortSalt UTF-8 byte length for RSA-OAEP-2048 encapsulation.");
  }
  const cohortId = safeMeta.cohortId !== undefined && safeMeta.cohortId !== null ? String(safeMeta.cohortId).trim() : "";
  const labelBytes = new TextEncoder().encode(`GENO-COHORT-SEARCH-KEY-v1|${cohortId}`);
  const ctBuf = await cryptoObj.subtle.encrypt(
    { name: "RSA-OAEP", label: labelBytes },
    pubKey,
    cleanSaltBytes
  );
  cleanSaltBytes.fill(0);
  const cipherHex = Array.from(new Uint8Array(ctBuf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  return JSON.stringify({
    version: "GENO-COHORT-SEARCH-KEY-v1",
    cohortId,
    saltCipherHex: cipherHex,
    createdAt: Date.now(),
  });
}

/**
 * PRIV-03: Unwrap an RSA-OAEP-2048 Cohort Search Key Envelope in RAM using the researcher's
 * non-extractable private key.
 */
export async function unwrapCohortSearchKeyEnvelope(envelopeInput, recipientPrivateKey) {
  let env = envelopeInput;
  if (typeof env === "string") {
    try {
      env = JSON.parse(env);
    } catch {
      throw new Error("Malformed cohort search key envelope JSON.");
    }
  }
  if (!env || typeof env !== "object" || Array.isArray(env) || env.version !== "GENO-COHORT-SEARCH-KEY-v1") {
    throw new Error("Invalid cohort search key envelope version.");
  }
  if (typeof env.saltCipherHex !== "string" || !/^[0-9a-fA-F]{512,}$/.test(env.saltCipherHex.trim()) || env.saltCipherHex.trim().length % 2 !== 0) {
    throw new Error("Invalid saltCipherHex in cohort search key envelope.");
  }
  let privKey = recipientPrivateKey;
  if (
    typeof privKey === "string" ||
    (privKey && typeof privKey === "object" && !privKey.algorithm && ("kty" in privKey || "d" in privKey || "n" in privKey))
  ) {
    privKey = await importPrivateKey(privKey);
  } else {
    privKey = assertStrongRsaPrivateKey(privKey);
  }
  const cohortId = typeof env.cohortId === "string" ? env.cohortId.trim() : "";
  const labelBytes = new TextEncoder().encode(`GENO-COHORT-SEARCH-KEY-v1|${cohortId}`);
  const cleanHex = env.saltCipherHex.trim();
  const ctBytes = new Uint8Array(cleanHex.match(/.{1,2}/g).map((b) => parseInt(b, 16)));
  const decBuf = await cryptoObj.subtle.decrypt({ name: "RSA-OAEP", label: labelBytes }, privKey, ctBytes);
  const decView = new Uint8Array(decBuf);
  try {
    const salt = new TextDecoder("utf-8", { fatal: true }).decode(decView).trim();
    if (!salt) throw new Error("Decrypted cohort search salt is empty.");
    return { cohortSalt: salt, cohortId };
  } finally {
    decView.fill(0);
  }
}
