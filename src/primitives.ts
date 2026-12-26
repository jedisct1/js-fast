/**
 * The slow parts of the cipher.
 *
 * They ship as their own file, so that a bundler can replace `#primitives` with native code.
 */
export { cdec, cenc } from "./core.ts";
export { deriveKey } from "./prf.ts";
export { generateSequence } from "./prng.ts";
export { generateSBoxPool } from "./sbox.ts";
