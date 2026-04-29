/**
 * ChaCha20 Stream Cipher — Pure JavaScript Implementation
 * Sesuai RFC 8439 (formerly RFC 7539)
 */

/**
 * Rotate left 32-bit integer
 */
function rotl32(v, n) {
  return ((v << n) | (v >>> (32 - n))) >>> 0;
}

/**
 * ChaCha20 Quarter Round
 */
function quarterRound(state, a, b, c, d) {
  state[a] = (state[a] + state[b]) >>> 0; state[d] ^= state[a]; state[d] = rotl32(state[d], 16);
  state[c] = (state[c] + state[d]) >>> 0; state[b] ^= state[c]; state[b] = rotl32(state[b], 12);
  state[a] = (state[a] + state[b]) >>> 0; state[d] ^= state[a]; state[d] = rotl32(state[d], 8);
  state[c] = (state[c] + state[d]) >>> 0; state[b] ^= state[c]; state[b] = rotl32(state[b], 7);
}

/**
 * ChaCha20 Block Function
 * @param {Uint8Array} key    - 32 bytes
 * @param {number}    counter - 32-bit counter
 * @param {Uint8Array} nonce  - 12 bytes
 * @returns {Uint8Array}      - 64 bytes keystream block
 */
function chacha20Block(key, counter, nonce) {
  // Initialize state
  const state = new Uint32Array(16);
  // Constants: "expand 32-byte k"
  state[0]  = 0x61707865;
  state[1]  = 0x3320646e;
  state[2]  = 0x79622d32;
  state[3]  = 0x6b206574;
  // Key (8 x 32-bit little-endian)
  const keyView = new DataView(key.buffer, key.byteOffset);
  for (let i = 0; i < 8; i++) {
    state[4 + i] = keyView.getUint32(i * 4, true);
  }
  // Counter
  state[12] = counter >>> 0;
  // Nonce (3 x 32-bit little-endian)
  const nonceView = new DataView(nonce.buffer, nonce.byteOffset);
  state[13] = nonceView.getUint32(0, true);
  state[14] = nonceView.getUint32(4, true);
  state[15] = nonceView.getUint32(8, true);

  // Working copy
  const working = new Uint32Array(state);

  // 20 rounds (10 column + 10 diagonal)
  for (let i = 0; i < 10; i++) {
    // Column rounds
    quarterRound(working, 0, 4, 8, 12);
    quarterRound(working, 1, 5, 9, 13);
    quarterRound(working, 2, 6, 10, 14);
    quarterRound(working, 3, 7, 11, 15);
    // Diagonal rounds
    quarterRound(working, 0, 5, 10, 15);
    quarterRound(working, 1, 6, 11, 12);
    quarterRound(working, 2, 7, 8, 13);
    quarterRound(working, 3, 4, 9, 14);
  }

  // Add working state to original
  for (let i = 0; i < 16; i++) {
    working[i] = (working[i] + state[i]) >>> 0;
  }

  // Serialize to little-endian bytes
  const output = new Uint8Array(64);
  const outView = new DataView(output.buffer);
  for (let i = 0; i < 16; i++) {
    outView.setUint32(i * 4, working[i], true);
  }
  return output;
}

/**
 * ChaCha20 Encrypt/Decrypt (symmetric)
 * @param {Uint8Array} key     - 32 bytes
 * @param {number}    counter  - initial counter value
 * @param {Uint8Array} nonce   - 12 bytes
 * @param {Uint8Array} message - plaintext or ciphertext
 * @returns {Uint8Array}
 */
function chacha20(key, counter, nonce, message) {
  const output = new Uint8Array(message.length);
  let blockCount = Math.ceil(message.length / 64);

  for (let i = 0; i < blockCount; i++) {
    const keystream = chacha20Block(key, (counter + i) >>> 0, nonce);
    const start = i * 64;
    const end = Math.min(start + 64, message.length);
    for (let j = start; j < end; j++) {
      output[j] = message[j] ^ keystream[j - start];
    }
  }
  return output;
}

/* ===== Utility helpers ===== */

function hexToBytes(hex) {
  if (hex.length % 2 !== 0) throw new Error('Hex string harus panjang genap');
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
  }
  return bytes;
}

function bytesToHex(bytes) {
  return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

function randomHex(byteCount) {
  const arr = new Uint8Array(byteCount);
  crypto.getRandomValues(arr);
  return bytesToHex(arr);
}

function textToBytes(text) {
  return new TextEncoder().encode(text);
}

function bytesToText(bytes) {
  return new TextDecoder().decode(bytes);
}

// Expose globals
window.ChaCha20 = {
  encrypt(keyHex, nonceHex, counter, plaintext) {
    const key   = hexToBytes(keyHex);
    const nonce = hexToBytes(nonceHex);
    const msg   = textToBytes(plaintext);
    const enc   = chacha20(key, counter, nonce, msg);
    return bytesToHex(enc);
  },
  decrypt(keyHex, nonceHex, counter, cipherHex) {
    const key    = hexToBytes(keyHex);
    const nonce  = hexToBytes(nonceHex);
    const cipher = hexToBytes(cipherHex);
    const dec    = chacha20(key, counter, nonce, cipher);
    return bytesToText(dec);
  },
  randomHex,
};
