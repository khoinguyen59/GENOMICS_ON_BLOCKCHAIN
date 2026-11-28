import { expect } from "chai";
import {
  encryptGenomicDataChunked,
  decryptGenomicDataChunked,
} from "../../crypto/client_crypto.js";

async function run() {
  console.log("=== ADVERSARIAL TEST 4: CHUNKED ENCRYPTION BOUNDARY & FUZZ TESTING ===");
  let failCount = 0;

  // Test A: 0-byte file (Empty Genomic Input)
  try {
    const emptyRes = await encryptGenomicDataChunked(new Uint8Array(0));
    console.log("Empty input chunkCount:", emptyRes.chunkCount, "payload length:", emptyRes.payload.length);
    const decryptedEmpty = await decryptGenomicDataChunked(emptyRes.payload, emptyRes.keyHex, { asString: false });
    console.log("Decrypted empty size:", decryptedEmpty.length);
    if (decryptedEmpty.length === 0) {
      console.log("  [PASS] 0-byte input handled safely.");
    } else {
      failCount++;
      console.error("  [FAIL] 0-byte input decrypted to non-zero length:", decryptedEmpty.length);
    }
  } catch (e) {
    failCount++;
    console.error("  [FAIL] 0-byte input threw error:", e.message);
  }

  // Test B: Exactly 64KB chunk boundary
  const boundaryData = new Uint8Array(65536);
  boundaryData.fill(0x42);
  const boundaryRes = await encryptGenomicDataChunked(boundaryData, { chunkSize: 65536 });
  console.log("64KB boundary chunkCount:", boundaryRes.chunkCount);
  const decryptedBoundary = await decryptGenomicDataChunked(boundaryRes.payload, boundaryRes.keyHex, { asString: false });
  const boundaryOk = decryptedBoundary.length === 65536 && decryptedBoundary.every(b => b === 0x42);
  if (boundaryOk) {
    console.log("  [PASS] 64KB boundary match: true");
  } else {
    failCount++;
    console.error("  [FAIL] 64KB boundary mismatch!");
  }

  // Test C: Header Tampering - Corrupt the Chunk Count in Header
  console.log("\nTesting Header Tampering: modifying chunkCount from 1 to 9999...");
  const validData = new TextEncoder().encode("SAMPLE_GENOME_DATA_FOR_TAMPER_TEST");
  const validEnc = await encryptGenomicDataChunked(validData);
  const tamperedPayload = new Uint8Array(validEnc.payload);
  const view = new DataView(tamperedPayload.buffer, tamperedPayload.byteOffset, tamperedPayload.byteLength);
  view.setUint32(8, 9999, false); // Fake 9999 chunks

  try {
    await decryptGenomicDataChunked(tamperedPayload, validEnc.keyHex);
    failCount++;
    console.error("  [FAIL] Header chunkCount tamper was NOT caught!");
  } catch (e) {
    console.log("  [PASS] Header tamper threw error as expected:", e.message);
  }

  // Test D: Payload truncation (Cut off before last byte)
  console.log("\nTesting Payload Truncation: truncating 5 bytes from payload...");
  const truncatedPayload = validEnc.payload.slice(0, validEnc.payload.length - 5);
  try {
    await decryptGenomicDataChunked(truncatedPayload, validEnc.keyHex);
    failCount++;
    console.error("  [FAIL] Truncation was NOT caught!");
  } catch (e) {
    console.log("  [PASS] Truncation caught:", e.message);
  }

  // Helper to split a GNC2 payload into header (20B) + discrete chunk frames
  function parseGnc2Frames(payload) {
    const dv = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
    const chunkCount = dv.getUint32(8, false);
    const header = payload.slice(0, 20);
    const frames = [];
    let off = 20;
    for (let i = 0; i < chunkCount; i++) {
      const packedLen = dv.getUint32(off, false);
      const frameEnd = off + 4 + packedLen;
      frames.push(payload.slice(off, frameEnd));
      off = frameEnd;
    }
    return { header, frames };
  }

  function joinUint8Arrays(parts) {
    const total = parts.reduce((acc, p) => acc + p.length, 0);
    const out = new Uint8Array(total);
    let pos = 0;
    for (const p of parts) {
      out.set(p, pos);
      pos += p.length;
    }
    return out;
  }

  const multiPlainA = new Uint8Array(48);
  multiPlainA.fill(0x41);
  multiPlainA.set(new Uint8Array(16).fill(0x42), 16);
  multiPlainA.set(new Uint8Array(16).fill(0x43), 32);
  const encMultiA = await encryptGenomicDataChunked(multiPlainA, { chunkSize: 16 });
  const parsedA = parseGnc2Frames(encMultiA.payload);

  // Test E (Gate 22 / TW-S5-L01): GNC2 Chunk Reorder MUST fail authentication
  console.log("\nTesting GNC2 Chunk Reorder (swap chunk 1 & chunk 2)...");
  const reordered = joinUint8Arrays([parsedA.header, parsedA.frames[0], parsedA.frames[2], parsedA.frames[1]]);
  try {
    await decryptGenomicDataChunked(reordered, encMultiA.keyHex, { asString: false });
    failCount++;
    console.error("  [FAIL] GNC2 chunk reorder was NOT caught!");
  } catch (e) {
    console.log("  [PASS] GNC2 chunk reorder rejected:", e.message);
  }

  // Test F (Gate 22 / TW-S5-L01): GNC2 Chunk Drop (even with rewritten header counts) MUST fail authentication
  console.log("\nTesting GNC2 Chunk Drop (drop chunk 2 + rewrite header chunkCount=2, totalSize=32)...");
  const dropHeader = new Uint8Array(parsedA.header);
  const dropView = new DataView(dropHeader.buffer, dropHeader.byteOffset, dropHeader.byteLength);
  dropView.setUint32(8, 2, false);
  dropView.setBigUint64(12, 32n, false);
  const dropped = joinUint8Arrays([dropHeader, parsedA.frames[0], parsedA.frames[1]]);
  try {
    await decryptGenomicDataChunked(dropped, encMultiA.keyHex, { asString: false });
    failCount++;
    console.error("  [FAIL] GNC2 chunk drop was NOT caught!");
  } catch (e) {
    console.log("  [PASS] GNC2 chunk drop rejected:", e.message);
  }

  // Test G (Gate 22 / TW-S5-L01): GNC2 Chunk Duplication (replace chunk 2 with chunk 1) MUST fail authentication
  console.log("\nTesting GNC2 Chunk Duplication (duplicate chunk 1 into slot 2)...");
  const duplicated = joinUint8Arrays([parsedA.header, parsedA.frames[0], parsedA.frames[1], parsedA.frames[1]]);
  try {
    await decryptGenomicDataChunked(duplicated, encMultiA.keyHex, { asString: false });
    failCount++;
    console.error("  [FAIL] GNC2 chunk duplication was NOT caught!");
  } catch (e) {
    console.log("  [PASS] GNC2 chunk duplication rejected:", e.message);
  }

  // Test H (Gate 22 / TW-S5-L01): GNC2 Cross-File Same-Key Splice MUST fail authentication (streamId AAD binding)
  console.log("\nTesting GNC2 Cross-File Same-Key Splice (splice File B chunk 1 into File A)...");
  const multiPlainB = new Uint8Array(48);
  multiPlainB.fill(0x58);
  const encMultiB = await encryptGenomicDataChunked(multiPlainB, { chunkSize: 16, key: encMultiA.keyHex });
  const parsedB = parseGnc2Frames(encMultiB.payload);
  const spliced = joinUint8Arrays([parsedA.header, parsedA.frames[0], parsedB.frames[1], parsedA.frames[2]]);
  try {
    await decryptGenomicDataChunked(spliced, encMultiA.keyHex, { asString: false });
    failCount++;
    console.error("  [FAIL] GNC2 cross-file same-key splice was NOT caught!");
  } catch (e) {
    console.log("  [PASS] GNC2 cross-file same-key splice rejected:", e.message);
  }

  if (failCount > 0) {
    console.error(`[FAIL] Chunked fuzz suite finished with ${failCount} failure(s).`);
    process.exit(1);
  }
  console.log("[PASS] All 8 chunked encryption boundary, tamper, reorder, drop, duplication & cross-file splice checks passed.");
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
