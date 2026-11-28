/**
 * @file index.js
 * @description Master barrel export for the modular Genomics Cryptographic Suite.
 *              Note: `./zk/groth16_prover.js` (heavy snarkjs BN254 prover) and `./client_crypto.js`
 *              (top-level façade) are intentionally imported separately to keep bundle/tree-shaking lean.
 * @module crypto
 */

export * from "./core/symmetric.js";
export * from "./core/asymmetric.js";
export * from "./core/streaming.js";
export * from "./storage/key_vault.js";
export * from "./reporting/pdf_generator.js";
