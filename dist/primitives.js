// src/core.ts
function modAdd(a, b, radix) {
  if (radix === 256)
    return a + b & 255;
  return (a + b) % radix;
}
function modSub(a, b, radix) {
  if (radix === 256)
    return a - b & 255;
  return (a + radix - b % radix) % radix;
}
function esLayer(params, pool, data, sboxIndex) {
  const { branchDist1, branchDist2, wordLength, radix } = params;
  const perm = pool.sboxes[sboxIndex].perm;
  const sum = perm[modAdd(data[0], data[wordLength - branchDist2], radix)];
  const next = branchDist1 > 0 ? perm[modSub(sum, data[branchDist1], radix)] : perm[sum];
  data.copyWithin(0, 1, wordLength);
  data[wordLength - 1] = next;
}
function dsLayer(params, pool, data, sboxIndex) {
  const { branchDist1, branchDist2, wordLength, radix } = params;
  const inv = pool.sboxes[sboxIndex].inv;
  const last = inv[data[wordLength - 1]];
  const intermediate = branchDist1 > 0 ? inv[modAdd(last, data[branchDist1 - 1], radix)] : inv[last];
  const next = modSub(intermediate, data[wordLength - branchDist2 - 1], radix);
  data.copyWithin(1, 0, wordLength - 1);
  data[0] = next;
}
function resolveSBoxIndex(seq, layer, sboxCount) {
  return seq.length > 0 ? seq[layer] : layer % sboxCount;
}
function cenc(params, pool, seq, input, output) {
  output.set(input);
  for (let layer = 0;layer < params.numLayers; layer++) {
    esLayer(params, pool, output, resolveSBoxIndex(seq, layer, params.sboxCount));
  }
}
function cdec(params, pool, seq, input, output) {
  output.set(input);
  for (let layer = params.numLayers - 1;layer >= 0; layer--) {
    dsLayer(params, pool, output, resolveSBoxIndex(seq, layer, params.sboxCount));
  }
}
// src/prf.ts
import { createCipheriv } from "node:crypto";
var AES_BLOCK_SIZE = 16;
var AES_KEY_SIZE = 16;
var CMAC_RB = 135;
function aesEncryptBlock(key, block) {
  const cipher = createCipheriv("aes-128-ecb", key, null);
  cipher.setAutoPadding(false);
  const encrypted = cipher.update(block);
  cipher.final();
  return new Uint8Array(encrypted);
}
function generateCmacSubkeys(key) {
  const block = aesEncryptBlock(key, new Uint8Array(AES_BLOCK_SIZE));
  const k1 = leftShiftAndXor(block, CMAC_RB);
  const k2 = leftShiftAndXor(k1, CMAC_RB);
  return { k1, k2 };
}
function leftShiftAndXor(input, xorByte) {
  const output = new Uint8Array(AES_BLOCK_SIZE);
  let carry = 0;
  for (let i = AES_BLOCK_SIZE - 1;i >= 0; i--) {
    const b = input[i];
    output[i] = (b << 1 | carry) & 255;
    carry = b >> 7 & 1;
  }
  if (input[0] >> 7 & 1) {
    output[AES_BLOCK_SIZE - 1] ^= xorByte;
  }
  return output;
}
function aesCmac(key, message) {
  const { k1, k2 } = generateCmacSubkeys(key);
  const blockCount = message.length === 0 ? 1 : Math.ceil(message.length / AES_BLOCK_SIZE);
  const lastBlockOffset = (blockCount - 1) * AES_BLOCK_SIZE;
  const hasFullLastBlock = message.length > 0 && message.length % AES_BLOCK_SIZE === 0;
  const lastBlock = new Uint8Array(AES_BLOCK_SIZE);
  if (hasFullLastBlock) {
    for (let i = 0;i < AES_BLOCK_SIZE; i++) {
      lastBlock[i] = message[lastBlockOffset + i] ^ k1[i];
    }
  } else {
    const remaining = message.length - lastBlockOffset;
    lastBlock.set(message.subarray(lastBlockOffset));
    lastBlock[remaining] = 128;
    for (let i = 0;i < AES_BLOCK_SIZE; i++) {
      lastBlock[i] ^= k2[i];
    }
  }
  const state = new Uint8Array(AES_BLOCK_SIZE);
  for (let blockIndex = 0;blockIndex < blockCount - 1; blockIndex++) {
    const blockOffset = blockIndex * AES_BLOCK_SIZE;
    for (let i = 0;i < AES_BLOCK_SIZE; i++) {
      state[i] ^= message[blockOffset + i];
    }
    state.set(aesEncryptBlock(key, state));
  }
  for (let i = 0;i < AES_BLOCK_SIZE; i++) {
    state[i] ^= lastBlock[i];
  }
  return aesEncryptBlock(key, state);
}
function deriveKey(masterKey, input, outputLength) {
  if (masterKey.length !== AES_KEY_SIZE) {
    throw new Error("Master key must be 16 bytes");
  }
  if (outputLength === 0) {
    throw new Error("Output length must be > 0");
  }
  const output = new Uint8Array(outputLength);
  const buffer = new Uint8Array(4 + input.length);
  const bufferView = new DataView(buffer.buffer);
  buffer.set(input, 4);
  let bytesGenerated = 0;
  let counter = 0;
  while (bytesGenerated < outputLength) {
    bufferView.setUint32(0, counter, false);
    const cmacOutput = aesCmac(masterKey, buffer);
    const toCopy = Math.min(outputLength - bytesGenerated, AES_BLOCK_SIZE);
    output.set(cmacOutput.subarray(0, toCopy), bytesGenerated);
    bytesGenerated += toCopy;
    counter++;
  }
  return output;
}
// src/prng.ts
import { createCipheriv as createCipheriv2 } from "node:crypto";
var AES_BLOCK_SIZE2 = 16;
var AES_KEY_SIZE2 = 16;
var ZEROS = new Uint8Array(4096);
function incrementCounter(counter) {
  for (let i = AES_BLOCK_SIZE2 - 1;i >= 0; i--) {
    counter[i] = counter[i] + 1 & 255;
    if (counter[i] !== 0)
      break;
  }
}

class PrngState {
  ctr;
  buffer = new Uint8Array(0);
  bufferPos = 0;
  constructor(key, nonce) {
    const counter = new Uint8Array(nonce);
    incrementCounter(counter);
    this.ctr = createCipheriv2("aes-128-ctr", key, counter);
    counter.fill(0);
  }
  getBytes(output) {
    for (let offset = 0;offset < output.length; ) {
      if (this.bufferPos === this.buffer.length)
        this.refill();
      const chunkLength = Math.min(output.length - offset, this.buffer.length - this.bufferPos);
      output.set(this.buffer.subarray(this.bufferPos, this.bufferPos + chunkLength), offset);
      this.bufferPos += chunkLength;
      offset += chunkLength;
    }
  }
  refill() {
    if (this.ctr === null)
      throw new Error("PRNG has been cleaned up");
    this.buffer.fill(0);
    this.buffer = this.ctr.update(ZEROS);
    this.bufferPos = 0;
  }
  nextU32() {
    const bytes = new Uint8Array(4);
    this.getBytes(bytes);
    return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(0, false);
  }
  uniform(bound) {
    if (bound <= 1)
      return 0;
    const bound64 = BigInt(bound);
    const threshold = Number((0x100000000n - bound64) % bound64);
    for (;; ) {
      const r = this.nextU32();
      const product = BigInt(r) * bound64;
      const low = Number(product & 0xffffffffn);
      if (low >= threshold) {
        return Number(product >> 32n);
      }
    }
  }
  cleanup() {
    this.buffer.fill(0);
    this.bufferPos = this.buffer.length;
    if (this.ctr === null)
      return;
    try {
      this.ctr.final();
    } catch {}
    this.ctr = null;
  }
}
function splitKeyMaterial(keyMaterial, zeroizeIvSuffix) {
  const key = keyMaterial.slice(0, AES_KEY_SIZE2);
  const iv = keyMaterial.slice(AES_KEY_SIZE2, AES_KEY_SIZE2 + AES_BLOCK_SIZE2);
  if (zeroizeIvSuffix) {
    iv[AES_BLOCK_SIZE2 - 1] = 0;
    iv[AES_BLOCK_SIZE2 - 2] = 0;
  }
  return { key, iv };
}
function highByteSequence(numLayers, prng) {
  const seq = new Uint32Array(numLayers);
  const bytes = new Uint8Array(Math.min(4 * numLayers, ZEROS.length));
  try {
    for (let i = 0;i < numLayers; ) {
      const chunk = bytes.subarray(0, Math.min(bytes.length, 4 * (numLayers - i)));
      prng.getBytes(chunk);
      for (let offset = 0;offset < chunk.length; offset += 4) {
        seq[i++] = chunk[offset];
      }
    }
  } finally {
    bytes.fill(0);
  }
  return seq;
}
function generateSequence(numLayers, poolSize, keyMaterial) {
  const { key, iv } = splitKeyMaterial(keyMaterial, true);
  const prng = new PrngState(key, iv);
  key.fill(0);
  iv.fill(0);
  try {
    if (poolSize === 256)
      return highByteSequence(numLayers, prng);
    const seq = new Uint32Array(numLayers);
    for (let i = 0;i < numLayers; i++) {
      seq[i] = prng.uniform(poolSize);
    }
    return seq;
  } finally {
    prng.cleanup();
  }
}
// src/sbox.ts
function generateSBox(radix, prng) {
  const perm = new Uint8Array(radix);
  const inv = new Uint8Array(radix);
  for (let i = 0;i < radix; i++) {
    perm[i] = i;
  }
  for (let i = radix - 1;i > 0; i--) {
    const j = prng.uniform(i + 1);
    [perm[i], perm[j]] = [perm[j], perm[i]];
  }
  for (let i = 0;i < radix; i++) {
    inv[perm[i]] = i;
  }
  return { perm, inv };
}
function generateSBoxPool(radix, count, keyMaterial) {
  const { key, iv } = splitKeyMaterial(keyMaterial, false);
  const prng = new PrngState(key, iv);
  key.fill(0);
  iv.fill(0);
  const pool = { sboxes: [], radix };
  try {
    for (let i = 0;i < count; i++) {
      pool.sboxes.push(generateSBox(radix, prng));
    }
  } catch (error) {
    wipeSBoxPool(pool);
    throw error;
  } finally {
    prng.cleanup();
  }
  return pool;
}
function wipeSBoxPool(pool) {
  for (const sbox of pool.sboxes) {
    sbox.perm.fill(0);
    sbox.inv.fill(0);
  }
}
export {
  cdec,
  cenc,
  deriveKey,
  generateSBoxPool,
  generateSequence
};
