// src/cipher.ts
import {
  cdec,
  cenc,
  deriveKey,
  generateSBoxPool,
  generateSequence
} from "#primitives";

// src/encoding.ts
var encoder = new TextEncoder;
var LABEL_INSTANCE1 = encoder.encode("instance1");
var LABEL_INSTANCE2 = encoder.encode("instance2");
var LABEL_FPE_POOL = encoder.encode("FPE Pool");
var LABEL_FPE_SEQ = encoder.encode("FPE SEQ");
var LABEL_TWEAK = encoder.encode("tweak");
function writeU32Be(value) {
  const bytes = new Uint8Array(4);
  new DataView(bytes.buffer).setUint32(0, value, false);
  return bytes;
}
function encodeParts(parts) {
  const totalLength = parts.reduce((total, part) => total + 4 + part.length, 4);
  const encoded = new Uint8Array(totalLength);
  const view = new DataView(encoded.buffer);
  let offset = 0;
  view.setUint32(offset, parts.length, false);
  offset += 4;
  for (const part of parts) {
    view.setUint32(offset, part.length, false);
    offset += 4;
    encoded.set(part, offset);
    offset += part.length;
  }
  return encoded;
}
function buildSetup1Input(params) {
  return encodeParts([
    LABEL_INSTANCE1,
    writeU32Be(params.radix),
    writeU32Be(params.sboxCount),
    LABEL_FPE_POOL
  ]);
}
function buildSetup2Input(params, tweak) {
  return encodeParts([
    LABEL_INSTANCE1,
    writeU32Be(params.radix),
    writeU32Be(params.sboxCount),
    LABEL_INSTANCE2,
    writeU32Be(params.wordLength),
    writeU32Be(params.numLayers),
    writeU32Be(params.branchDist1),
    writeU32Be(params.branchDist2),
    LABEL_FPE_SEQ,
    LABEL_TWEAK,
    tweak
  ]);
}

// src/errors.ts
class FastError extends Error {
}

class InvalidRadixError extends FastError {
  name = "InvalidRadixError";
  constructor() {
    super("Radix must be between 4 and 256");
  }
}

class InvalidWordLengthError extends FastError {
  name = "InvalidWordLengthError";
  constructor(message = "Word length must be >= 2") {
    super(message);
  }
}

class InvalidSBoxCountError extends FastError {
  name = "InvalidSBoxCountError";
  constructor() {
    super("S-box count must be > 0");
  }
}

class InvalidBranchDistError extends FastError {
  name = "InvalidBranchDistError";
}

class InvalidLengthError extends FastError {
  name = "InvalidLengthError";
  constructor() {
    super("Input length does not match word length");
  }
}

class InvalidValueError extends FastError {
  name = "InvalidValueError";
  constructor() {
    super("Input value exceeds radix");
  }
}

class InvalidParametersError extends FastError {
  name = "InvalidParametersError";
  constructor(message = "Invalid parameters") {
    super(message);
  }
}

// src/prng.ts
var ZEROS = new Uint8Array(4096);

// src/sbox.ts
function wipeSBoxPool(pool) {
  for (const sbox of pool.sboxes) {
    sbox.perm.fill(0);
    sbox.inv.fill(0);
  }
}

// src/cipher.ts
var AES_KEY_SIZE = 16;
var DERIVED_KEY_SIZE = 32;
function deriveSBoxPool(params, key) {
  const poolKeyMaterial = deriveKey(key, buildSetup1Input(params), DERIVED_KEY_SIZE);
  try {
    return generateSBoxPool(params.radix, params.sboxCount, poolKeyMaterial);
  } finally {
    poolKeyMaterial.fill(0);
  }
}

class FastCipher {
  params;
  masterKey;
  sboxPool;
  ownsPool;
  destroyed = false;
  cachedTweak = null;
  cachedSeq = null;
  constructor(params, masterKey, sboxPool, ownsPool) {
    this.params = params;
    this.masterKey = new Uint8Array(masterKey);
    this.sboxPool = sboxPool;
    this.ownsPool = ownsPool;
  }
  static create(params, key) {
    FastCipher.validateParams(params, key);
    return new FastCipher(params, key, deriveSBoxPool(params, key), true);
  }
  static withSharedPool(params, key, pool) {
    FastCipher.validateParams(params, key);
    if (pool.radix !== params.radix || pool.sboxes.length !== params.sboxCount) {
      throw new InvalidParametersError("S-box pool does not match the parameters");
    }
    return new FastCipher(params, key, pool, false);
  }
  static validateParams(params, key) {
    if (!Number.isInteger(params.radix) || params.radix < 4 || params.radix > 256) {
      throw new InvalidRadixError;
    }
    if (!Number.isInteger(params.wordLength) || params.wordLength < 2 || params.numLayers <= 0 || params.numLayers % params.wordLength !== 0) {
      throw new InvalidWordLengthError("Word length must be >= 2 and numLayers must be a positive multiple of wordLength");
    }
    if (!Number.isInteger(params.sboxCount) || params.sboxCount <= 0) {
      throw new InvalidSBoxCountError;
    }
    if (!Number.isInteger(params.branchDist1) || params.branchDist1 > params.wordLength - 2) {
      throw new InvalidBranchDistError("branchDist1 must be <= wordLength - 2");
    }
    if (!Number.isInteger(params.branchDist2) || params.branchDist2 < 1 || params.branchDist2 > params.wordLength - 1 || params.branchDist2 > params.wordLength - params.branchDist1 - 1) {
      throw new InvalidBranchDistError("branchDist2 is out of valid range");
    }
    if (key.length !== AES_KEY_SIZE) {
      throw new Error("Key must be 16 bytes");
    }
  }
  hasCachedSequenceFor(tweak) {
    if (this.cachedSeq === null) {
      return false;
    }
    if (tweak.length === 0) {
      return this.cachedTweak === null;
    }
    const cachedTweak = this.cachedTweak;
    if (cachedTweak === null || tweak.length !== cachedTweak.length) {
      return false;
    }
    return tweak.every((value, index) => value === cachedTweak[index]);
  }
  ensureSequence(tweak) {
    if (this.hasCachedSequenceFor(tweak)) {
      return this.cachedSeq;
    }
    const seqKeyMaterial = deriveKey(this.masterKey, buildSetup2Input(this.params, tweak), DERIVED_KEY_SIZE);
    let seq;
    try {
      seq = generateSequence(this.params.numLayers, this.params.sboxCount, seqKeyMaterial);
    } finally {
      seqKeyMaterial.fill(0);
    }
    this.cachedSeq?.fill(0);
    this.cachedTweak?.fill(0);
    this.cachedTweak = tweak.length === 0 ? null : new Uint8Array(tweak);
    this.cachedSeq = seq;
    return seq;
  }
  validateInput(data) {
    if (data.length !== this.params.wordLength) {
      throw new InvalidLengthError;
    }
    for (const value of data) {
      if (value >= this.params.radix) {
        throw new InvalidValueError;
      }
    }
  }
  assertNotDestroyed() {
    if (this.destroyed) {
      throw new Error("Cipher has been destroyed");
    }
  }
  encrypt(plaintext, tweak = new Uint8Array(0)) {
    this.assertNotDestroyed();
    this.validateInput(plaintext);
    const seq = this.ensureSequence(tweak);
    const ciphertext = new Uint8Array(this.params.wordLength);
    cenc(this.params, this.sboxPool, seq, plaintext, ciphertext);
    return ciphertext;
  }
  decrypt(ciphertext, tweak = new Uint8Array(0)) {
    this.assertNotDestroyed();
    this.validateInput(ciphertext);
    const seq = this.ensureSequence(tweak);
    const plaintext = new Uint8Array(this.params.wordLength);
    cdec(this.params, this.sboxPool, seq, ciphertext, plaintext);
    return plaintext;
  }
  destroy() {
    if (this.destroyed)
      return;
    this.masterKey.fill(0);
    this.cachedSeq?.fill(0);
    this.cachedSeq = null;
    this.cachedTweak?.fill(0);
    this.cachedTweak = null;
    if (this.ownsPool)
      wipeSBoxPool(this.sboxPool);
    this.destroyed = true;
  }
}
// src/params.ts
var SBOX_POOL_SIZE = 256;
var ROUND_L_VALUES = [2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 16, 32, 50, 64, 100];
var ROUND_RADICES = [
  4,
  5,
  6,
  7,
  8,
  9,
  10,
  11,
  12,
  13,
  14,
  15,
  16,
  100,
  128,
  256,
  1000,
  1024,
  1e4,
  65536
];
var ROUND_TABLE = [
  [165, 135, 117, 105, 96, 89, 83, 78, 74, 68, 59, 52, 52, 53, 57],
  [131, 107, 93, 83, 76, 70, 66, 62, 59, 54, 48, 46, 47, 48, 53],
  [113, 92, 80, 72, 65, 61, 57, 54, 51, 46, 44, 43, 44, 46, 52],
  [102, 83, 72, 64, 59, 55, 51, 48, 46, 43, 41, 41, 43, 45, 50],
  [94, 76, 66, 59, 54, 50, 47, 44, 42, 41, 39, 39, 42, 44, 50],
  [88, 72, 62, 56, 51, 47, 44, 42, 40, 39, 38, 38, 41, 43, 49],
  [83, 68, 59, 53, 48, 45, 42, 39, 39, 38, 37, 37, 40, 43, 49],
  [79, 65, 56, 50, 46, 43, 40, 38, 38, 37, 36, 37, 40, 42, 48],
  [76, 62, 54, 48, 44, 41, 38, 37, 37, 36, 35, 36, 39, 42, 48],
  [73, 60, 52, 47, 43, 39, 37, 36, 36, 35, 34, 36, 39, 41, 48],
  [71, 58, 50, 45, 41, 38, 36, 36, 35, 34, 34, 35, 39, 41, 47],
  [69, 57, 49, 44, 40, 37, 36, 35, 34, 34, 33, 35, 38, 41, 47],
  [67, 55, 48, 43, 39, 36, 35, 34, 34, 33, 33, 35, 38, 41, 47],
  [40, 33, 28, 27, 26, 26, 25, 25, 25, 26, 26, 30, 34, 37, 44],
  [38, 31, 27, 26, 25, 25, 25, 25, 25, 25, 26, 30, 34, 37, 44],
  [33, 27, 25, 24, 23, 23, 23, 23, 23, 24, 25, 29, 33, 37, 44],
  [32, 22, 21, 21, 21, 21, 21, 21, 21, 22, 23, 28, 32, 36, 43],
  [32, 22, 21, 21, 21, 21, 21, 21, 21, 22, 23, 28, 32, 36, 43],
  [32, 22, 18, 18, 18, 18, 19, 19, 19, 20, 21, 27, 32, 35, 42],
  [32, 22, 17, 17, 17, 17, 17, 18, 18, 19, 21, 26, 31, 35, 42]
];
function interpolate(x, x0, x1, y0, y1) {
  if (x1 === x0) {
    return y0;
  }
  const ratio = (x - x0) / (x1 - x0);
  if (ratio <= 0) {
    return y0;
  }
  if (ratio >= 1) {
    return y1;
  }
  return y0 + ratio * (y1 - y0);
}
function roundsForRow(rowIndex, ell) {
  const row = ROUND_TABLE[rowIndex];
  const lastIndex = ROUND_L_VALUES.length - 1;
  const maxWordLength = ROUND_L_VALUES[lastIndex];
  if (ell <= ROUND_L_VALUES[0]) {
    return row[0];
  }
  if (ell >= maxWordLength) {
    const baseRounds = row[lastIndex];
    return Math.max(baseRounds, baseRounds * Math.sqrt(ell / maxWordLength));
  }
  for (let i = 1;i <= lastIndex; i++) {
    const lowerLength = ROUND_L_VALUES[i - 1];
    const upperLength = ROUND_L_VALUES[i];
    if (ell <= upperLength) {
      return interpolate(ell, lowerLength, upperLength, row[i - 1], row[i]);
    }
  }
  return row[lastIndex];
}
function lookupRecommendedRounds(radix, ell) {
  const lastIndex = ROUND_RADICES.length - 1;
  if (radix <= ROUND_RADICES[0]) {
    return roundsForRow(0, ell);
  }
  if (radix >= ROUND_RADICES[lastIndex]) {
    return roundsForRow(lastIndex, ell);
  }
  const logRadix = Math.log(radix);
  for (let i = 1;i <= lastIndex; i++) {
    const lowerRadix = ROUND_RADICES[i - 1];
    const upperRadix = ROUND_RADICES[i];
    if (radix <= upperRadix) {
      return interpolate(logRadix, Math.log(lowerRadix), Math.log(upperRadix), roundsForRow(i - 1, ell), roundsForRow(i, ell));
    }
  }
  return roundsForRow(lastIndex, ell);
}
function calculateRecommendedParams(radix, wordLength, securityLevel = 128) {
  if (!Number.isInteger(radix) || !Number.isInteger(wordLength) || radix < 4 || wordLength < 2) {
    throw new InvalidParametersError;
  }
  const secLevel = securityLevel === 0 ? 128 : securityLevel;
  const wCandidate = Math.ceil(Math.sqrt(wordLength));
  const branchDist1 = wordLength <= 2 ? 0 : Math.min(wCandidate, wordLength - 2);
  const branchDist2 = Math.min(branchDist1 > 1 ? branchDist1 - 1 : 1, wordLength - branchDist1 - 1);
  let rounds = lookupRecommendedRounds(radix, wordLength);
  if (rounds < 1)
    rounds = 1;
  const roundsU = Math.ceil(rounds);
  const numLayers = roundsU * wordLength;
  return {
    radix,
    wordLength,
    sboxCount: SBOX_POOL_SIZE,
    numLayers,
    branchDist1,
    branchDist2,
    securityLevel: secLevel
  };
}
export {
  FastCipher,
  FastError,
  InvalidBranchDistError,
  InvalidLengthError,
  InvalidParametersError,
  InvalidRadixError,
  InvalidSBoxCountError,
  InvalidValueError,
  InvalidWordLengthError,
  calculateRecommendedParams
};
