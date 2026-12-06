// End-to-end encryption of shared files, done entirely in the browser.
//
// The server only ever stores ciphertext: the key travels in the link's
// fragment (#k=…, never sent to the server) or is derived from a passphrase
// the sender hands over separately.
//
// Format (version 1). One share key encrypts every file of the share.
// - Each file is cut into plaintext chunks of CHUNK bytes; each chunk becomes
//   ciphertext + 16-byte tag. An empty file is one empty chunk.
// - Nonce (12 bytes) = file index (u32, big-endian) || counter (u64, big-endian).
//   Chunk i of file f uses (f, i); the file name uses (f, 2^64-1).
//   Share-level items use file index 2^32-1: key check (counter 0),
//   message for the recipient (counter 1).
// - Associated data = [1, kind]: kind 0 = chunk, 1 = last chunk, 2 = file name,
//   3 = message, 4 = key check. The last-chunk flag detects truncation.
// Algorithms: AES-256-GCM and AES-128-GCM (Web Crypto) and ChaCha20-Poly1305
// (RFC 8439, implemented below because browsers don't ship it).

const ShareCrypto = (() => {
  const CHUNK = 8 * 1024 * 1024;
  const TAG = 16;
  const VERSION = 1;
  const KIND = { chunk: 0, last: 1, name: 2, message: 3, check: 4 };
  const SHARE_INDEX = 0xffffffff;
  const CHECK_TEXT = "share-e2e-v1";
  const PBKDF2_ITERATIONS = 600000;

  const ALGOS = {
    "aes-256-gcm": { label: "AES-256-GCM", keyLen: 32 },
    "chacha20-poly1305": { label: "ChaCha20-Poly1305", keyLen: 32 },
    "aes-128-gcm": { label: "AES-128-GCM", keyLen: 16 },
  };

  const enc = new TextEncoder();
  const dec = new TextDecoder("utf-8", { fatal: true });

  // ---------- base64url ----------

  function b64u(bytes) {
    let s = "";
    for (let i = 0; i < bytes.length; i += 0x8000) {
      s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    }
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function unb64u(str) {
    const s = atob(str.replace(/-/g, "+").replace(/_/g, "/"));
    const out = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
    return out;
  }

  // ---------- ChaCha20 (RFC 8439 §2.3–2.4) ----------

  function chachaBlock(key32, counter, nonce32, out32) {
    const s = new Uint32Array(16);
    s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
    for (let i = 0; i < 8; i++) s[4 + i] = key32[i];
    s[12] = counter;
    s[13] = nonce32[0]; s[14] = nonce32[1]; s[15] = nonce32[2];
    let x0 = s[0], x1 = s[1], x2 = s[2], x3 = s[3], x4 = s[4], x5 = s[5], x6 = s[6], x7 = s[7],
      x8 = s[8], x9 = s[9], x10 = s[10], x11 = s[11], x12 = s[12], x13 = s[13], x14 = s[14], x15 = s[15];
    for (let i = 0; i < 10; i++) {
      // Column rounds
      x0 = (x0 + x4) | 0; x12 ^= x0; x12 = (x12 << 16) | (x12 >>> 16);
      x8 = (x8 + x12) | 0; x4 ^= x8; x4 = (x4 << 12) | (x4 >>> 20);
      x0 = (x0 + x4) | 0; x12 ^= x0; x12 = (x12 << 8) | (x12 >>> 24);
      x8 = (x8 + x12) | 0; x4 ^= x8; x4 = (x4 << 7) | (x4 >>> 25);
      x1 = (x1 + x5) | 0; x13 ^= x1; x13 = (x13 << 16) | (x13 >>> 16);
      x9 = (x9 + x13) | 0; x5 ^= x9; x5 = (x5 << 12) | (x5 >>> 20);
      x1 = (x1 + x5) | 0; x13 ^= x1; x13 = (x13 << 8) | (x13 >>> 24);
      x9 = (x9 + x13) | 0; x5 ^= x9; x5 = (x5 << 7) | (x5 >>> 25);
      x2 = (x2 + x6) | 0; x14 ^= x2; x14 = (x14 << 16) | (x14 >>> 16);
      x10 = (x10 + x14) | 0; x6 ^= x10; x6 = (x6 << 12) | (x6 >>> 20);
      x2 = (x2 + x6) | 0; x14 ^= x2; x14 = (x14 << 8) | (x14 >>> 24);
      x10 = (x10 + x14) | 0; x6 ^= x10; x6 = (x6 << 7) | (x6 >>> 25);
      x3 = (x3 + x7) | 0; x15 ^= x3; x15 = (x15 << 16) | (x15 >>> 16);
      x11 = (x11 + x15) | 0; x7 ^= x11; x7 = (x7 << 12) | (x7 >>> 20);
      x3 = (x3 + x7) | 0; x15 ^= x3; x15 = (x15 << 8) | (x15 >>> 24);
      x11 = (x11 + x15) | 0; x7 ^= x11; x7 = (x7 << 7) | (x7 >>> 25);
      // Diagonal rounds
      x0 = (x0 + x5) | 0; x15 ^= x0; x15 = (x15 << 16) | (x15 >>> 16);
      x10 = (x10 + x15) | 0; x5 ^= x10; x5 = (x5 << 12) | (x5 >>> 20);
      x0 = (x0 + x5) | 0; x15 ^= x0; x15 = (x15 << 8) | (x15 >>> 24);
      x10 = (x10 + x15) | 0; x5 ^= x10; x5 = (x5 << 7) | (x5 >>> 25);
      x1 = (x1 + x6) | 0; x12 ^= x1; x12 = (x12 << 16) | (x12 >>> 16);
      x11 = (x11 + x12) | 0; x6 ^= x11; x6 = (x6 << 12) | (x6 >>> 20);
      x1 = (x1 + x6) | 0; x12 ^= x1; x12 = (x12 << 8) | (x12 >>> 24);
      x11 = (x11 + x12) | 0; x6 ^= x11; x6 = (x6 << 7) | (x6 >>> 25);
      x2 = (x2 + x7) | 0; x13 ^= x2; x13 = (x13 << 16) | (x13 >>> 16);
      x8 = (x8 + x13) | 0; x7 ^= x8; x7 = (x7 << 12) | (x7 >>> 20);
      x2 = (x2 + x7) | 0; x13 ^= x2; x13 = (x13 << 8) | (x13 >>> 24);
      x8 = (x8 + x13) | 0; x7 ^= x8; x7 = (x7 << 7) | (x7 >>> 25);
      x3 = (x3 + x4) | 0; x14 ^= x3; x14 = (x14 << 16) | (x14 >>> 16);
      x9 = (x9 + x14) | 0; x4 ^= x9; x4 = (x4 << 12) | (x4 >>> 20);
      x3 = (x3 + x4) | 0; x14 ^= x3; x14 = (x14 << 8) | (x14 >>> 24);
      x9 = (x9 + x14) | 0; x4 ^= x9; x4 = (x4 << 7) | (x4 >>> 25);
    }
    out32[0] = x0 + s[0]; out32[1] = x1 + s[1]; out32[2] = x2 + s[2]; out32[3] = x3 + s[3];
    out32[4] = x4 + s[4]; out32[5] = x5 + s[5]; out32[6] = x6 + s[6]; out32[7] = x7 + s[7];
    out32[8] = x8 + s[8]; out32[9] = x9 + s[9]; out32[10] = x10 + s[10]; out32[11] = x11 + s[11];
    out32[12] = x12 + s[12]; out32[13] = x13 + s[13]; out32[14] = x14 + s[14]; out32[15] = x15 + s[15];
  }

  // Little-endian u32 words from bytes (offset must allow 4*n bytes).
  function words(bytes, n) {
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const w = new Uint32Array(n);
    for (let i = 0; i < n; i++) w[i] = dv.getUint32(i * 4, true);
    return w;
  }

  // XORs `data` with the keystream starting at block `counter`, into `out`.
  function chachaXor(key32, nonce32, counter, data, out) {
    const block32 = new Uint32Array(16);
    const block8 = new Uint8Array(block32.buffer);
    const littleEndian = new Uint8Array(new Uint32Array([1]).buffer)[0] === 1;
    for (let pos = 0; pos < data.length; pos += 64) {
      chachaBlock(key32, counter++, nonce32, block32);
      if (!littleEndian) {
        for (let i = 0; i < 16; i++) {
          const v = block32[i];
          block32[i] = ((v & 0xff) << 24) | ((v & 0xff00) << 8) | ((v >>> 8) & 0xff00) | (v >>> 24);
        }
      }
      const n = Math.min(64, data.length - pos);
      for (let i = 0; i < n; i++) out[pos + i] = data[pos + i] ^ block8[i];
    }
  }

  // ---------- Poly1305 (RFC 8439 §2.5), 13-bit limbs ----------

  class Poly1305 {
    constructor(key) {
      const t = new Uint16Array(8);
      const k = new Uint8Array(key.subarray(0, 16));
      k[3] &= 15; k[7] &= 15; k[11] &= 15; k[15] &= 15;
      k[4] &= 252; k[8] &= 252; k[12] &= 252;
      for (let i = 0; i < 8; i++) t[i] = k[2 * i] | (k[2 * i + 1] << 8);
      this.r = Poly1305.limbs(t, 0);
      this.h = new Float64Array(10);
      this.pad = new Uint16Array(8);
      for (let i = 0; i < 8; i++) this.pad[i] = key[16 + 2 * i] | (key[17 + 2 * i] << 8);
      this.buf = new Uint8Array(16);
      this.bufLen = 0;
      this.t = new Uint16Array(8);
      this.d = new Float64Array(10);
    }

    static limbs(t, hibit) {
      return Float64Array.of(
        t[0] & 0x1fff,
        ((t[0] >>> 13) | (t[1] << 3)) & 0x1fff,
        ((t[1] >>> 10) | (t[2] << 6)) & 0x1fff,
        ((t[2] >>> 7) | (t[3] << 9)) & 0x1fff,
        ((t[3] >>> 4) | (t[4] << 12)) & 0x1fff,
        (t[4] >>> 1) & 0x1fff,
        ((t[4] >>> 14) | (t[5] << 2)) & 0x1fff,
        ((t[5] >>> 11) | (t[6] << 5)) & 0x1fff,
        ((t[6] >>> 8) | (t[7] << 8)) & 0x1fff,
        (t[7] >>> 5) | hibit,
      );
    }

    // Processes one full 16-byte block at bytes[off].
    block(bytes, off) {
      const t = this.t, h = this.h, r = this.r, d = this.d;
      for (let i = 0; i < 8; i++) t[i] = bytes[off + 2 * i] | (bytes[off + 2 * i + 1] << 8);
      h[0] += t[0] & 0x1fff;
      h[1] += ((t[0] >>> 13) | (t[1] << 3)) & 0x1fff;
      h[2] += ((t[1] >>> 10) | (t[2] << 6)) & 0x1fff;
      h[3] += ((t[2] >>> 7) | (t[3] << 9)) & 0x1fff;
      h[4] += ((t[3] >>> 4) | (t[4] << 12)) & 0x1fff;
      h[5] += (t[4] >>> 1) & 0x1fff;
      h[6] += ((t[4] >>> 14) | (t[5] << 2)) & 0x1fff;
      h[7] += ((t[5] >>> 11) | (t[6] << 5)) & 0x1fff;
      h[8] += ((t[6] >>> 8) | (t[7] << 8)) & 0x1fff;
      h[9] += (t[7] >>> 5) | 2048;
      // h *= r mod 2^130 - 5 (2^130 ≡ 5): every product fits exactly in a double.
      let c = 0;
      for (let i = 0; i < 10; i++) {
        let s = c;
        for (let j = 0; j < 10; j++) {
          s += j <= i ? h[j] * r[i - j] : h[j] * 5 * r[i - j + 10];
        }
        c = Math.floor(s / 8192);
        d[i] = s - c * 8192;
      }
      d[0] += c * 5;
      c = Math.floor(d[0] / 8192);
      d[0] -= c * 8192;
      d[1] += c;
      for (let i = 0; i < 10; i++) h[i] = d[i];
    }

    update(bytes) {
      let off = 0;
      if (this.bufLen) {
        const n = Math.min(16 - this.bufLen, bytes.length);
        this.buf.set(bytes.subarray(0, n), this.bufLen);
        this.bufLen += n;
        off = n;
        if (this.bufLen < 16) return;
        this.block(this.buf, 0);
        this.bufLen = 0;
      }
      for (; off + 16 <= bytes.length; off += 16) this.block(bytes, off);
      if (off < bytes.length) {
        this.buf.set(bytes.subarray(off));
        this.bufLen = bytes.length - off;
      }
    }

    // Zero padding to a 16-byte boundary (AEAD construction, §2.8).
    padTo16() {
      if (this.bufLen) {
        this.buf.fill(0, this.bufLen);
        this.block(this.buf, 0);
        this.bufLen = 0;
      }
    }

    finish() {
      const h = Array.from(this.h);
      let c;
      // Full carry.
      for (let pass = 0; pass < 2; pass++) {
        c = 0;
        for (let i = 0; i < 10; i++) {
          h[i] += c;
          c = Math.floor(h[i] / 8192);
          h[i] -= c * 8192;
        }
        h[0] += c * 5;
      }
      c = Math.floor(h[0] / 8192); h[0] -= c * 8192; h[1] += c;
      // g = h + 5 - 2^130; use g when h >= p.
      const g = new Array(10);
      c = 5;
      for (let i = 0; i < 10; i++) {
        g[i] = h[i] + c;
        c = Math.floor(g[i] / 8192);
        g[i] -= c * 8192;
      }
      const f = c ? g : h; // carry out of limb 9 means h + 5 >= 2^130
      const w = new Uint16Array(8);
      w[0] = f[0] | (f[1] << 13);
      w[1] = (f[1] >>> 3) | (f[2] << 10);
      w[2] = (f[2] >>> 6) | (f[3] << 7);
      w[3] = (f[3] >>> 9) | (f[4] << 4);
      w[4] = (f[4] >>> 12) | (f[5] << 1) | (f[6] << 14);
      w[5] = (f[6] >>> 2) | (f[7] << 11);
      w[6] = (f[7] >>> 5) | (f[8] << 8);
      w[7] = (f[8] >>> 8) | (f[9] << 5);
      const out = new Uint8Array(16);
      let carry = 0;
      for (let i = 0; i < 8; i++) {
        const v = w[i] + this.pad[i] + carry;
        carry = v >>> 16;
        out[2 * i] = v & 0xff;
        out[2 * i + 1] = (v >>> 8) & 0xff;
      }
      return out;
    }
  }

  function le64(n) {
    const b = new Uint8Array(8);
    new DataView(b.buffer).setUint32(0, n % 0x100000000, true);
    new DataView(b.buffer).setUint32(4, Math.floor(n / 0x100000000), true);
    return b;
  }

  function chachaTag(key32, nonce32, aad, ct) {
    const otk32 = new Uint32Array(16);
    chachaBlock(key32, 0, nonce32, otk32);
    const otk = new Uint8Array(32);
    const dv = new DataView(otk.buffer);
    for (let i = 0; i < 8; i++) dv.setUint32(i * 4, otk32[i], true);
    const p = new Poly1305(otk);
    p.update(aad); p.padTo16();
    p.update(ct); p.padTo16();
    p.update(le64(aad.length));
    p.update(le64(ct.length));
    return p.finish();
  }

  const chacha = {
    encrypt(key, nonce, aad, data) {
      const key32 = words(key, 8), nonce32 = words(nonce, 3);
      const out = new Uint8Array(data.length + TAG);
      const ct = out.subarray(0, data.length);
      chachaXor(key32, nonce32, 1, data, ct);
      out.set(chachaTag(key32, nonce32, aad, ct), data.length);
      return out;
    },
    decrypt(key, nonce, aad, data) {
      if (data.length < TAG) throw new Error("bad");
      const key32 = words(key, 8), nonce32 = words(nonce, 3);
      const ct = data.subarray(0, data.length - TAG);
      const tag = chachaTag(key32, nonce32, aad, ct);
      let diff = 0;
      for (let i = 0; i < TAG; i++) diff |= tag[i] ^ data[ct.length + i];
      if (diff) throw new Error("bad");
      const out = new Uint8Array(ct.length);
      chachaXor(key32, nonce32, 1, ct, out);
      return out;
    },
  };

  // ---------- Share key ----------

  function available() {
    return !!(globalThis.isSecureContext && globalThis.crypto && crypto.subtle);
  }

  function nonce(fileIndex, counter) {
    const n = new Uint8Array(12);
    const dv = new DataView(n.buffer);
    dv.setUint32(0, fileIndex);
    if (counter === "max") {
      dv.setUint32(4, 0xffffffff);
      dv.setUint32(8, 0xffffffff);
    } else {
      dv.setUint32(4, Math.floor(counter / 0x100000000));
      dv.setUint32(8, counter % 0x100000000);
    }
    return n;
  }

  const aad = (kind) => Uint8Array.of(VERSION, kind);

  /** A key able to encrypt and decrypt items of one share. */
  class ShareKey {
    constructor(algo, raw) {
      if (!ALGOS[algo]) throw new Error("Algorithme inconnu : " + algo);
      if (raw.length !== ALGOS[algo].keyLen) throw new Error("Clé de mauvaise longueur.");
      this.algo = algo;
      this.raw = raw;
      this.aesKey = null;
    }

    static random(algo) {
      return new ShareKey(algo, crypto.getRandomValues(new Uint8Array(ALGOS[algo].keyLen)));
    }

    static fromLink(algo, encoded) {
      return new ShareKey(algo, unb64u(encoded));
    }

    static async fromPassphrase(algo, passphrase, salt) {
      const base = await crypto.subtle.importKey("raw", enc.encode(passphrase.normalize("NFC")), "PBKDF2", false, ["deriveBits"]);
      const bits = await crypto.subtle.deriveBits(
        { name: "PBKDF2", hash: "SHA-256", salt, iterations: PBKDF2_ITERATIONS },
        base,
        ALGOS[algo].keyLen * 8,
      );
      return new ShareKey(algo, new Uint8Array(bits));
    }

    linkSecret() {
      return b64u(this.raw);
    }

    async seal(n, kind, data) {
      if (this.algo === "chacha20-poly1305") return chacha.encrypt(this.raw, n, aad(kind), data);
      this.aesKey ??= await crypto.subtle.importKey("raw", this.raw, "AES-GCM", false, ["encrypt", "decrypt"]);
      return new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: n, additionalData: aad(kind), tagLength: 128 }, this.aesKey, data));
    }

    async open(n, kind, data) {
      try {
        if (this.algo === "chacha20-poly1305") return chacha.decrypt(this.raw, n, aad(kind), data);
        this.aesKey ??= await crypto.subtle.importKey("raw", this.raw, "AES-GCM", false, ["encrypt", "decrypt"]);
        return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: n, additionalData: aad(kind), tagLength: 128 }, this.aesKey, data));
      } catch {
        throw new Error("Déchiffrement impossible : clé incorrecte ou fichier altéré.");
      }
    }

    async makeCheck() {
      return b64u(await this.seal(nonce(SHARE_INDEX, 0), KIND.check, enc.encode(CHECK_TEXT)));
    }

    /** True when this key opens the share's key check (right key or passphrase). */
    async verify(check) {
      try {
        const plain = await this.open(nonce(SHARE_INDEX, 0), KIND.check, unb64u(check));
        return dec.decode(plain) === CHECK_TEXT;
      } catch {
        return false;
      }
    }

    async sealText(text, fileIndex, kind) {
      const n = kind === KIND.message ? nonce(SHARE_INDEX, 1) : nonce(fileIndex, "max");
      return b64u(await this.seal(n, kind, enc.encode(text)));
    }

    async openText(encoded, fileIndex, kind) {
      const n = kind === KIND.message ? nonce(SHARE_INDEX, 1) : nonce(fileIndex, "max");
      return dec.decode(await this.open(n, kind, unb64u(encoded)));
    }

    encryptName(name, fileIndex) { return this.sealText(name, fileIndex, KIND.name); }
    decryptName(encoded, fileIndex) { return this.openText(encoded, fileIndex, KIND.name); }
    encryptMessage(text) { return this.sealText(text, SHARE_INDEX, KIND.message); }
    decryptMessage(encoded) { return this.openText(encoded, SHARE_INDEX, KIND.message); }

    encryptChunk(fileIndex, i, isLast, plain) {
      return this.seal(nonce(fileIndex, i), isLast ? KIND.last : KIND.chunk, plain);
    }

    decryptChunk(fileIndex, i, isLast, data) {
      return this.open(nonce(fileIndex, i), isLast ? KIND.last : KIND.chunk, data);
    }
  }

  /** Number of chunks for a plaintext of `size` bytes (at least one). */
  const chunkCount = (size) => Math.max(1, Math.ceil(size / CHUNK));
  const encryptedSize = (size) => size + chunkCount(size) * TAG;
  /** Plaintext size from the stored (encrypted) size. */
  const plainSize = (encSize) => encSize - Math.max(1, Math.ceil(encSize / (CHUNK + TAG))) * TAG;

  function randomSalt() {
    return b64u(crypto.getRandomValues(new Uint8Array(16)));
  }

  /** Random passphrase such as "k7xq-2mpa-r9tz-w4hn-c3vd" (100 bits). */
  function generatePassphrase() {
    const alphabet = "abcdefghjkmnpqrstuvwxyz23456789";
    const groups = [];
    for (let g = 0; g < 5; g++) {
      let s = "";
      while (s.length < 4) {
        const b = crypto.getRandomValues(new Uint8Array(1))[0];
        if (b < 248) s += alphabet[b % 31]; // 248 = 8 * 31: no modulo bias
      }
      groups.push(s);
    }
    return groups.join("-");
  }

  /**
   * Wraps a key (raw bytes) with another key, for the personal cloud: the cloud
   * key is stored encrypted by the passphrase and by the recovery phrase.
   * Nonce index 2 is reserved for this (0 = check, 1 = message).
   */
  async function wrapKey(wrapper, raw) {
    return b64u(await wrapper.seal(nonce(SHARE_INDEX, 2), KIND.check, raw));
  }
  async function unwrapKey(wrapper, algo, wrapped) {
    const raw = await wrapper.open(nonce(SHARE_INDEX, 2), KIND.check, unb64u(wrapped));
    return new ShareKey(algo, raw);
  }
  /** Seals bytes with a key of the personal cloud, in a numbered slot (3 = private key). */
  async function sealSlot(wrapper, slot, bytes) {
    return b64u(await wrapper.seal(nonce(SHARE_INDEX, slot), KIND.check, bytes));
  }
  async function openSlot(wrapper, slot, encoded) {
    return wrapper.open(nonce(SHARE_INDEX, slot), KIND.check, unb64u(encoded));
  }

  // ---------- Sharing with another account (ECDH P-256) ----------

  const ECDH = { name: "ECDH", namedCurve: "P-256" };

  /** A new key pair: the public half as base64url, the private half as PKCS#8 bytes. */
  async function generatePair() {
    const pair = await crypto.subtle.generateKey(ECDH, true, ["deriveBits"]);
    const pub = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
    const priv = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
    return { pub: b64u(pub), priv };
  }
  const importPrivate = (pkcs8) => crypto.subtle.importKey("pkcs8", pkcs8, ECDH, false, ["deriveBits"]);
  const importPublic = (encoded) => crypto.subtle.importKey("raw", unb64u(encoded), ECDH, false, []);

  /** AES key shared by two accounts: the same key results from either side. */
  async function peerAes(myPriv, peerPub) {
    const secret = await crypto.subtle.deriveBits({ name: "ECDH", public: peerPub }, myPriv, 256);
    const base = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveKey"]);
    return crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: enc.encode("share-wrap-v1") },
      base,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
  }

  /** Seals bytes for one peer: random 12-byte IV, then the ciphertext. */
  async function sealForPeer(myPriv, peerPub, bytes) {
    const key = await peerAes(myPriv, peerPub);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, bytes));
    const out = new Uint8Array(iv.length + ct.length);
    out.set(iv, 0);
    out.set(ct, iv.length);
    return b64u(out);
  }
  async function openFromPeer(myPriv, peerPub, encoded) {
    const data = unb64u(encoded);
    const key = await peerAes(myPriv, peerPub);
    try {
      return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: data.subarray(0, 12) }, key, data.subarray(12)));
    } catch {
      throw new Error("Déchiffrement impossible : partage invalide.");
    }
  }

  return {
    CHUNK, TAG, ALGOS, ShareKey, available, chunkCount, encryptedSize, plainSize,
    randomSalt, generatePassphrase, b64u, unb64u, wrapKey, unwrapKey,
    sealSlot, openSlot, generatePair, importPrivate, importPublic, sealForPeer, openFromPeer,
    _chacha: chacha, _Poly1305: Poly1305,
  };
})();

if (typeof module !== "undefined") module.exports = ShareCrypto;
