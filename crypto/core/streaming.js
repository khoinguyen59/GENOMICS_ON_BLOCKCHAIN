/**
 * @file streaming.js
 * @description 64KB chunked AEAD framing encryption/decryption architecture inspired by GA4GH Crypt4GH
 *              block framing (Blob.slice per-chunk slicing with a bounded 500MB payload ceiling),
 *              aligned with NIST SP 800-38D (AES-256-GCM) and RFC 8017 (RSA-OAEP 2048-bit) on native
 *              W3C Web Crypto API, leveraging hardware acceleration (Intel AES-NI and ARMv8 Crypto).
 * @module crypto/core/streaming
 */

import {
  generateSymmetricKey,
  importKeyFromHex,
  computeDataHash,
  decryptGenomicPayload,
  consumeKeyInvocationBudget,
  normalizeBinaryInput,
} from "./symmetric.js";

const cryptoObj =
  typeof window !== "undefined" && window.crypto
    ? window.crypto
    : globalThis.crypto;

if (!cryptoObj || !cryptoObj.subtle) {
  throw new Error("Web Crypto API (crypto.subtle) is required but not available in this environment.");
}

function buildChunkAadV1(chunkIndex, chunkCount, totalPlaintextSize) {
  const aad = new Uint8Array(16);
  const view = new DataView(aad.buffer);
  view.setUint32(0, chunkIndex >>> 0, false);
  view.setUint32(4, chunkCount >>> 0, false);
  view.setBigUint64(8, BigInt(totalPlaintextSize), false);
  return aad;
}

function buildChunkAadV2Legacy25B(chunkSize, chunkIndex, chunkCount, totalPlaintextSize) {
  // Legacy 25-byte GNC2 AAD (pre-streamId archives; opt-in only via allowLegacyGnc2NoStreamId: true)
  const aad = new Uint8Array(25);
  aad.set([0x47, 0x4E, 0x43, 0x32], 0);
  const view = new DataView(aad.buffer);
  view.setUint32(4, chunkSize >>> 0, false);
  view.setUint32(8, chunkIndex >>> 0, false);
  view.setUint32(12, chunkCount >>> 0, false);
  view.setBigUint64(16, BigInt(totalPlaintextSize), false);
  aad[24] = chunkIndex === chunkCount - 1 ? 1 : 0;
  return aad;
}

function buildChunkAadV2(chunkSize, chunkIndex, chunkCount, totalPlaintextSize, streamId, extraAad = null) {
  // 37-byte base AAD:
  //   magic[4] ("GNC2") || chunkSize[4] || chunkIndex[4] || chunkCount[4] ||
  //   totalPlaintextSize[8] || isFinal[1] || streamId[12] (chunk-0 random 96-bit stream nonce)
  // Optional extraAad is appended length-prefixed for caller context binding.
  if (!(streamId instanceof Uint8Array) || streamId.length !== 12) {
    throw new Error("Invalid GNC2 streamId: expected 12-byte Uint8Array.");
  }
  const extraBytes =
    extraAad !== null && extraAad !== undefined
      ? normalizeBinaryInput(extraAad, { allowString: true, label: "additionalData" }).bytes
      : null;
  const aadLen = extraBytes ? 37 + 4 + extraBytes.length : 37;
  const aad = new Uint8Array(aadLen);
  aad.set([0x47, 0x4E, 0x43, 0x32], 0);
  const view = new DataView(aad.buffer);
  view.setUint32(4, chunkSize >>> 0, false);
  view.setUint32(8, chunkIndex >>> 0, false);
  view.setUint32(12, chunkCount >>> 0, false);
  view.setBigUint64(16, BigInt(totalPlaintextSize), false);
  aad[24] = chunkIndex === chunkCount - 1 ? 1 : 0;
  aad.set(streamId, 25);
  if (extraBytes) {
    view.setUint32(37, extraBytes.length >>> 0, false);
    aad.set(extraBytes, 41);
  }
  return aad;
}

/**
 * Production Chunked Encryption for Big Data Genomics (.vcf, .fastq, .bam).
 * Follows GA4GH Crypt4GH chunking principles:
 * Encrypts data in discrete blocks (default 64KB per chunk) with individual 96-bit CSPRNG IVs,
 * binding magic, chunkSize, chunkIndex, chunkCount, totalPlaintextSize, isFinal, and a random
 * 96-bit per-stream streamId into every chunk's AES-256-GCM AAD to prevent cross-file splicing,
 * chunk reordering, and truncation. Bounded by a 500MB in-memory reassembly safety ceiling.
 *
 * @param {Uint8Array|ArrayBuffer|ArrayBufferView|Blob|string} data Input data
 * @param {Object} [options]
 * @param {number} [options.chunkSize=65536] Chunk size in bytes (default 64KB)
 * @param {Function} [options.onProgress] Progress callback (fraction, processedBytes, totalBytes)
 * @param {CryptoKey|string} [options.key] Optional symmetric key
 * @param {Uint8Array|string} [options.aad] Optional caller context AAD bound to every chunk
 * @returns {Promise<{ payload: Uint8Array, rawDataHash: string, keyHex: string, activeKey: CryptoKey, chunkCount: number, totalPlaintextSize: number, streamIdHex: string }>}
 */
const MAX_ALLOWED_PLAIN_BYTES = 500 * 1024 * 1024; // 500MB safety ceiling
const MAX_CHUNK_SIZE_BYTES = 16 * 1024 * 1024; // 16MB per-chunk ceiling
const MAX_CHUNK_COUNT = 500000; // Symmetric encrypt/decrypt chunk count ceiling (L-11)

function bytesEqual12(a, b) {
  for (let i = 0; i < 12; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

export async function encryptGenomicDataChunked(data, options = {}) {
  const safeOptions = options && typeof options === "object" ? options : {};
  const chunkSize = safeOptions.chunkSize === undefined ? 64 * 1024 : safeOptions.chunkSize; // 64KB default chunks
  if (!Number.isInteger(chunkSize) || chunkSize <= 0 || chunkSize > MAX_CHUNK_SIZE_BYTES) {
    throw new Error(`Invalid chunkSize: expected integer between 1 and ${MAX_CHUNK_SIZE_BYTES} bytes`);
  }
  const onProgress = typeof safeOptions.onProgress === "function" ? safeOptions.onProgress : () => {};

  const isBlobOrFile =
    Boolean(data) &&
    typeof data === "object" &&
    typeof data.slice === "function" &&
    typeof data.size === "number" &&
    Number.isFinite(data.size) &&
    data.size >= 0 &&
    typeof data.arrayBuffer === "function";

  let rawBytes = null;
  let ownedRawBytes = false;
  let totalBytes = 0;

  if (isBlobOrFile) {
    totalBytes = data.size;
  } else if (data && typeof data === "object" && typeof data.arrayBuffer === "function") {
    rawBytes = new Uint8Array(await data.arrayBuffer());
    ownedRawBytes = true;
    totalBytes = rawBytes.length;
  } else {
    // F37: Preserve full byte range of ArrayBuffer & ArrayBufferView (Uint16Array, DataView, etc.)
    // and reject plain objects ({ length: 5 }), null, undefined, or non-binary primitives with TypeError!
    const norm = normalizeBinaryInput(data, { allowString: true, label: "plaintext data" });
    rawBytes = norm.bytes;
    ownedRawBytes = norm.owned;
    totalBytes = rawBytes.length;
  }

  try {
    const knownKeyHex = typeof safeOptions.key === "string" ? safeOptions.key : null;
    const activeKey =
      typeof safeOptions.key === "string"
        ? await importKeyFromHex(safeOptions.key, {
            extractable: false,
            usages: ["encrypt", "decrypt"],
          })
        : safeOptions.key || (await generateSymmetricKey());

    if (totalBytes > MAX_ALLOWED_PLAIN_BYTES) {
      throw new Error("Plaintext size exceeds maximum allowed safe limit");
    }

    const chunkCount = Math.ceil(totalBytes / chunkSize) || 1;
    if (chunkCount > MAX_CHUNK_COUNT) {
      throw new Error(`Chunk count (${chunkCount}) exceeds maximum allowed safe limit (${MAX_CHUNK_COUNT})`);
    }
    const {
      invocationSequence,
      nonceBudgetRemaining,
      keyHex,
    } = await consumeKeyInvocationBudget(activeKey, chunkCount, {
      includeKeyHex: safeOptions.includeKeyHex !== false,
      knownKeyHex,
    });

    // Header: MAGIC (4) "GNC2" + ChunkSize (4) + ChunkCount (4) + TotalPlaintextSize (8) = 20 bytes
    const headerSize = 20;
    const totalCiphertextSize = totalBytes + chunkCount * 32;
    const fullPayload = new Uint8Array(headerSize + totalCiphertextSize);
    const view = new DataView(fullPayload.buffer, fullPayload.byteOffset, fullPayload.byteLength);

    // 'GNC2' = 0x47, 0x4E, 0x43, 0x32 (binds magic, chunkSize, chunkIndex, chunkCount, totalBytes, isFinal, streamId in AAD)
    fullPayload.set([0x47, 0x4E, 0x43, 0x32], 0);
    view.setUint32(4, chunkSize, false);
    view.setUint32(8, chunkCount, false);
    view.setBigUint64(12, BigInt(totalBytes), false);

    // Per-stream 96-bit CSPRNG streamId (stored as chunk 0's IV at bytes 24..36 and authenticated across ALL chunks)
    const streamId = cryptoObj.getRandomValues(new Uint8Array(12));
    const extraAad = safeOptions.aad ?? null;

    let offset = headerSize;
    for (let i = 0; i < chunkCount; i++) {
      const start = i * chunkSize;
      const end = Math.min(start + chunkSize, totalBytes);
      let slice;
      let ownedSlice = false;
      if (isBlobOrFile) {
        const sliceBlob = data.slice(start, end);
        const sliceBuf = await sliceBlob.arrayBuffer();
        slice = new Uint8Array(sliceBuf);
        ownedSlice = true;
      } else {
        slice = rawBytes.subarray(start, end);
      }

      let chunkIv;
      if (i === 0) {
        chunkIv = streamId;
      } else {
        chunkIv = new Uint8Array(12);
        do {
          cryptoObj.getRandomValues(chunkIv);
        } while (bytesEqual12(chunkIv, streamId));
      }
      const additionalData = buildChunkAadV2(chunkSize, i, chunkCount, totalBytes, streamId, extraAad);
      let encBuf;
      try {
        encBuf = await cryptoObj.subtle.encrypt(
          { name: "AES-GCM", iv: chunkIv, additionalData },
          activeKey,
          slice
        );
      } finally {
        if (ownedSlice && slice instanceof Uint8Array) {
          slice.fill(0);
        }
      }
      const chunkCipher = new Uint8Array(encBuf);
      const packedChunkLen = 12 + chunkCipher.length;

      view.setUint32(offset, packedChunkLen, false);
      offset += 4;
      fullPayload.set(chunkIv, offset);
      offset += 12;
      fullPayload.set(chunkCipher, offset);
      offset += chunkCipher.length;

      onProgress((i + 1) / chunkCount, end, totalBytes);
    }

    const rawDataHash = await computeDataHash(fullPayload);
    const streamIdHex = Array.from(streamId).map((b) => b.toString(16).padStart(2, "0")).join("");

    return {
      payload: fullPayload,
      rawDataHash,
      keyHex,
      activeKey,
      chunkCount,
      totalPlaintextSize: totalBytes,
      streamIdHex,
      invocationSequence,
      nonceBudgetRemaining,
    };
  } finally {
    if (ownedRawBytes && rawBytes instanceof Uint8Array) {
      rawBytes.fill(0);
    }
  }
}

/**
 * Decrypt a Chunked Genomic Package (GA4GH Crypt4GH style).
 * Safely parses chunks, verifies expectedRawDataHash BEFORE decryption when supplied/required,
 * decrypts each block, and reassembles the complete plaintext.
 * @param {Uint8Array|ArrayBuffer|ArrayBufferView} payloadBytes
 * @param {CryptoKey|string} key
 * @param {Object} [options]
 * @param {Function} [options.onProgress]
 * @param {boolean} [options.asString=true]
 * @param {Uint8Array|string} [options.aad]
 * @param {string} [options.expectedRawDataHash]
 * @param {boolean} [options.requireExpectedRawDataHash=false]
 * @param {boolean} [options.allowLegacyGnc1=false]
 * @returns {Promise<string|Uint8Array>}
 */
export async function decryptGenomicDataChunked(payloadBytes, key, options = {}) {
  const safeOptions = options && typeof options === "object" ? options : {};
  const onProgress = typeof safeOptions.onProgress === "function" ? safeOptions.onProgress : () => {};
  const asString = safeOptions.asString !== false;

  const { bytes } = normalizeBinaryInput(payloadBytes, {
    allowString: false,
    label: "chunked payload",
  });

  const hasExpectedHashOption =
    safeOptions.expectedRawDataHash !== undefined && safeOptions.expectedRawDataHash !== null;
  if (safeOptions.requireExpectedRawDataHash === true && !hasExpectedHashOption) {
    throw new Error("Missing expectedRawDataHash required for pre-decryption SHA-256 verification.");
  }
  if (hasExpectedHashOption) {
    if (typeof safeOptions.expectedRawDataHash !== "string") {
      throw new Error("Invalid expectedRawDataHash: expected 32-byte hex string.");
    }
    const cleanExpected = safeOptions.expectedRawDataHash.trim().replace(/^0x/i, "").toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(cleanExpected) || /^0+$/.test(cleanExpected)) {
      throw new Error("Invalid expectedRawDataHash: expected non-zero 32-byte SHA-256 hex digest.");
    }
    const computedHash = await computeDataHash(bytes);
    if (computedHash.toLowerCase() !== `0x${cleanExpected}`) {
      throw new Error(
        "Cryptographic tamper detected: chunked payload SHA-256 hash does not match expectedRawDataHash!"
      );
    }
  }

  let activeKey = key;
  if (typeof key === "string") {
    activeKey = await importKeyFromHex(key, { extractable: false, usages: ["decrypt"] });
  }
  if (!activeKey || typeof activeKey !== "object") {
    throw new Error("Invalid AES-256 decryption key.");
  }

  // Check MAGIC 'GNC2' (current) or 'GNC1' (legacy opt-in backward-compatible)
  const isGncPrefix =
    bytes.length >= 20 &&
    bytes[0] === 0x47 &&
    bytes[1] === 0x4E &&
    bytes[2] === 0x43;
  const isGnc2 = isGncPrefix && bytes[3] === 0x32;
  const isGnc1 = isGncPrefix && bytes[3] === 0x31;
  const isChunked = isGnc2 || isGnc1;

  if (!isChunked) {
    // Fallback to standard single-payload decryption for backward compatibility
    return await decryptGenomicPayload(bytes, activeKey, asString, {
      aad: safeOptions.aad,
      allowLegacyUnauthenticatedAad: safeOptions.allowLegacyUnauthenticatedAad,
    });
  }

  if (isGnc1 && safeOptions.allowLegacyGnc1 !== true) {
    throw new Error("Legacy GNC1 chunked payload rejected by default; pass { allowLegacyGnc1: true } to restore legacy GNC1 archives.");
  }

  if (bytes.length < 20) {
    throw new Error("Corrupted chunked payload: header size is smaller than 20 bytes");
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const chunkSize = view.getUint32(4, false);
  const chunkCount = view.getUint32(8, false);
  const totalPlaintextSizeRaw = view.getBigUint64(12, false);
  const totalPlaintextSize = Number(totalPlaintextSizeRaw);

  if (!Number.isInteger(chunkSize) || chunkSize <= 0 || chunkSize > MAX_CHUNK_SIZE_BYTES) {
    throw new Error(`Corrupted chunked payload: invalid chunkSize (${chunkSize})`);
  }
  if (!Number.isFinite(totalPlaintextSize) || totalPlaintextSize < 0) {
    throw new Error("Corrupted chunked payload: invalid totalPlaintextSize in header");
  }
  if (totalPlaintextSize > MAX_ALLOWED_PLAIN_BYTES) {
    throw new Error("Plaintext size exceeds maximum allowed safe limit");
  }
  if (chunkCount < 1 || chunkCount > MAX_CHUNK_COUNT) {
    throw new Error(`Corrupted chunked payload: unreasonable chunkCount (${chunkCount})`);
  }
  if (totalPlaintextSize > Math.max(0, bytes.length - 20)) {
    throw new Error("Corrupted chunked payload: declared plaintext size exceeds physical ciphertext length");
  }

  let streamId = null;
  if (isGnc2) {
    if (bytes.length < 20 + 4 + 28) {
      throw new Error("Corrupted GNC2 payload: truncated first chunk header/IV.");
    }
    const firstChunkLen = view.getUint32(20, false);
    if (firstChunkLen < 28 || 20 + 4 + firstChunkLen > bytes.length) {
      throw new Error("Corrupted GNC2 payload: invalid first chunk length.");
    }
    streamId = bytes.subarray(24, 36);
  }
  const extraAad = safeOptions.aad ?? null;
  const allowLegacyGnc2NoStreamId = safeOptions.allowLegacyGnc2NoStreamId === true && extraAad === null;
  let useLegacyGnc2Aad = false;

  const resultBytes = new Uint8Array(totalPlaintextSize);
  let readOffset = 20;
  let writeOffset = 0;
  let succeeded = false;

  try {
    for (let i = 0; i < chunkCount; i++) {
      if (readOffset + 4 > bytes.length) {
        throw new Error("Corrupted chunked payload: unexpected end of buffer reading chunk length");
      }
      const chunkLen = view.getUint32(readOffset, false);
      if (chunkLen < 28 || readOffset + 4 + chunkLen > bytes.length) {
        throw new Error("Corrupted chunked payload: unexpected end of buffer or invalid chunk length");
      }
      readOffset += 4;
      const chunkIv = bytes.subarray(readOffset, readOffset + 12);
      const chunkCiphertext = bytes.subarray(readOffset + 12, readOffset + chunkLen);
      readOffset += chunkLen;

      const additionalData = isGnc2
        ? useLegacyGnc2Aad
          ? buildChunkAadV2Legacy25B(chunkSize, i, chunkCount, totalPlaintextSize)
          : buildChunkAadV2(chunkSize, i, chunkCount, totalPlaintextSize, streamId, extraAad)
        : buildChunkAadV1(i, chunkCount, totalPlaintextSize);
      let decBuf;
      try {
        decBuf = await cryptoObj.subtle.decrypt(
          { name: "AES-GCM", iv: chunkIv, additionalData },
          activeKey,
          chunkCiphertext
        );
      } catch (chunkErr) {
        // Explicit opt-in backward-compatible decode ONLY on chunk 0 for pre-Wave-2 25-byte-AAD GNC2 archives
        if (isGnc2 && i === 0 && !useLegacyGnc2Aad && allowLegacyGnc2NoStreamId) {
          const legacyAad = buildChunkAadV2Legacy25B(chunkSize, i, chunkCount, totalPlaintextSize);
          decBuf = await cryptoObj.subtle.decrypt(
            { name: "AES-GCM", iv: chunkIv, additionalData: legacyAad },
            activeKey,
            chunkCiphertext
          );
          useLegacyGnc2Aad = true;
        } else {
          throw chunkErr;
        }
      }
      const plainChunk = new Uint8Array(decBuf);
      try {
        if (writeOffset + plainChunk.length > resultBytes.length) {
          throw new Error(
            `Corrupted chunked payload: decrypted chunk exceeds declared plaintextSize (${writeOffset + plainChunk.length} > ${resultBytes.length})`
          );
        }
        resultBytes.set(plainChunk, writeOffset);
        writeOffset += plainChunk.length;
      } finally {
        plainChunk.fill(0);
      }

      onProgress((i + 1) / chunkCount, writeOffset, totalPlaintextSize);
    }

    if (readOffset !== bytes.length) {
      throw new Error(
        `Corrupted chunked payload: unexpected trailing bytes (${bytes.length - readOffset} unauthenticated bytes)`
      );
    }

    if (writeOffset !== totalPlaintextSize) {
      throw new Error(
        `Corrupted chunked payload: decrypted size (${writeOffset}) does not match header plaintextSize (${totalPlaintextSize})`
      );
    }

    if (asString) {
      const decoded = new TextDecoder("utf-8", { fatal: true }).decode(resultBytes);
      succeeded = true;
      return decoded;
    }
    succeeded = true;
    return resultBytes;
  } finally {
    if (!succeeded || asString) {
      resultBytes.fill(0);
    }
  }
}