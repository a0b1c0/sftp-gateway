/**
 * Hash password using WebCrypto PBKDF2-HMAC-SHA256.
 * Format: pbkdf2_sha256$<iterations>$<base64_salt>$<base64_hash>
 * Verified directly by Rust gateway `src/auth/mod.rs`.
 */
export async function hashPassword(password, iterations = 100000) {
  const enc = new TextEncoder();
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations },
    keyMaterial,
    256
  );
  const hashBytes = new Uint8Array(bits);
  return `pbkdf2_sha256$${iterations}$${toBase64(salt)}$${toBase64(hashBytes)}`;
}

/**
 * Verify password against a `pbkdf2_sha256$<iterations>$<salt_b64>$<hash_b64>` string.
 */
export async function verifyPasswordHash(password, stored) {
  if (!stored || !String(stored).startsWith("pbkdf2_sha256$")) return false;
  const parts = String(stored).split("$");
  if (parts.length !== 4) return false;
  const iterations = Number(parts[1]);
  if (!Number.isInteger(iterations) || iterations < 10000) return false;
  let salt, expected;
  try {
    salt = base64ToBytes(parts[2]);
    expected = base64ToBytes(parts[3]);
  } catch {
    return false;
  }
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(String(password ?? "")),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations },
    keyMaterial,
    expected.length * 8
  );
  const derived = new Uint8Array(bits);
  if (derived.length !== expected.length) return false;
  let diff = 0;
  for (let i = 0; i < derived.length; i++) diff |= derived[i] ^ expected[i];
  return diff === 0;
}

function toBase64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function toHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function randomHex(byteLen = 32) {
  const len = Math.max(1, Math.trunc(Number(byteLen) || 32));
  return toHex(crypto.getRandomValues(new Uint8Array(len)));
}

export function constantTimeEqual(a, b) {
  const sa = String(a ?? "");
  const sb = String(b ?? "");
  const len = Math.max(sa.length, sb.length);
  let diff = sa.length ^ sb.length;
  for (let i = 0; i < len; i++) {
    diff |= (sa.charCodeAt(i) || 0) ^ (sb.charCodeAt(i) || 0);
  }
  return diff === 0;
}

async function hmacHex(secret, message) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(message));
  return toHex(new Uint8Array(sig));
}

/**
 * Derive a per-secret session cookie signing key:
 * HMAC-SHA256(masterKeyHex, "sftp-admin-cookie-v2:" + cookieSecret).
 * Falls back to HMAC-SHA256(fallbackSecret, ...) only when APP_MASTER_KEY is absent.
 */
export async function deriveCookieKey(masterKeyHex, cookieSecret, fallbackSecret = "") {
  const keySecret = String(masterKeyHex || "").trim() || String(fallbackSecret || "").trim();
  const cs = String(cookieSecret || "").trim();
  if (!keySecret || !cs) {
    throw new Error("cookie key derivation requires secret material");
  }
  return hmacHex(keySecret, `sftp-admin-cookie-v2:${cs}`);
}

/**
 * Issue a signed session cookie value: "v<sessionVersion>.<exp_sec>.<nonce>.<hmac_hex>"
 */
export async function signSessionCookie(secret, ttlSeconds = 43200, sessionVersion = 1) {
  const ver = Math.max(1, Math.trunc(Number(sessionVersion) || 1));
  const exp = Math.floor(Date.now() / 1000) + ttlSeconds;
  const nonce = toHex(crypto.getRandomValues(new Uint8Array(12)));
  const payload = `v${ver}.${exp}.${nonce}`;
  const sig = await hmacHex(secret, `sftp-admin-session:${payload}`);
  return `${payload}.${sig}`;
}

/**
 * Verify a signed session cookie value, expiration, and strict sessionVersion match.
 */
export async function verifySessionCookie(cookieVal, secret, expectedVersion = 1) {
  if (!cookieVal || !secret) return false;
  const parts = String(cookieVal).split(".");
  if (parts.length !== 4) return false;
  const [verTag, expStr, nonce, sig] = parts;
  const expVer = Math.max(1, Math.trunc(Number(expectedVersion) || 1));
  if (verTag !== `v${expVer}`) return false;
  if (!/^\d+$/.test(expStr) || !nonce || !sig) return false;
  const exp = Number(expStr);
  if (!Number.isFinite(exp) || exp <= Math.floor(Date.now() / 1000)) {
    return false;
  }
  const expected = await hmacHex(secret, `sftp-admin-session:${verTag}.${expStr}.${nonce}`);
  return constantTimeEqual(sig, expected);
}

/**
 * Generate RFC 9562 UUID v7 (48-bit UTC unix ms timestamp + version 7 + variant 2 + 74-bit CSPRNG).
 */
export function newId() {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  const ms = BigInt(Date.now());
  bytes[0] = Number((ms >> 40n) & 0xffn);
  bytes[1] = Number((ms >> 32n) & 0xffn);
  bytes[2] = Number((ms >> 24n) & 0xffn);
  bytes[3] = Number((ms >> 16n) & 0xffn);
  bytes[4] = Number((ms >> 8n) & 0xffn);
  bytes[5] = Number(ms & 0xffn);
  bytes[6] = (bytes[6] & 0x0f) | 0x70; // version 7
  bytes[8] = (bytes[8] & 0x3f) | 0x80; // RFC 4122/9562 variant 10xx
  return bytesToUuid(bytes);
}

export function bytesToUuid(bytes) {
  const hex = toHex(bytes);
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

export function uuidToBase64(uuidStr) {
  const clean = String(uuidStr || "").replace(/-/g, "").trim();
  if (clean.length !== 32 || !/^[0-9a-fA-F]{32}$/.test(clean)) {
    throw new Error(`invalid UUID: ${uuidStr}`);
  }
  const bytes = new Uint8Array(16);
  for (let i = 0; i < 16; i++) {
    bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return toBase64(bytes);
}

export function base64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function hexToBytes(hex) {
  const clean = String(hex || "").trim();
  if (clean.length !== 64 || !/^[0-9a-fA-F]{64}$/.test(clean)) {
    throw new Error("APP_MASTER_KEY must be 64 hex chars (32 bytes)");
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Encrypt sensitive string with AES-256-GCM using APP_MASTER_KEY and mandatory AAD scoping.
 * Format: aes256gcm2$<nonce_b64>$<ciphertext_plus_tag_b64>
 * Decrypted in memory by Rust gateway `decrypt_aes256gcm_with_aad`.
 */
export async function encryptAes256Gcm(plaintext, masterKeyHex, aad) {
  if (!plaintext) return null;
  if (!masterKeyHex) {
    throw new Error("APP_MASTER_KEY secret is not configured on Worker");
  }
  const aadStr = String(aad ?? "");
  if (!aadStr) {
    throw new Error("AES-256-GCM encryption requires a non-empty AAD scope");
  }
  const keyBytes = hexToBytes(masterKeyHex);
  const key = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "AES-GCM" },
    false,
    ["encrypt"]
  );
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const enc = new TextEncoder().encode(String(plaintext));
  const additionalData = new TextEncoder().encode(aadStr);
  const buf = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce, additionalData },
    key,
    enc
  );
  return `aes256gcm2$${toBase64(nonce)}$${toBase64(new Uint8Array(buf))}`;
}

/**
 * Decrypt AES-256-GCM string in memory.
 * - `aes256gcm2$<nonce_b64>$<ct_b64>`: requires non-empty `aad` and verifies AAD tag.
 * - `aes256gcm$<nonce_b64>$<ct_b64>`: legacy format without AAD, ONLY accepted when `allowLegacy === true`.
 */
export async function decryptAes256Gcm(encoded, masterKeyHex, aad, { allowLegacy = false } = {}) {
  if (!encoded) {
    throw new Error("unsupported encrypted secret format");
  }
  const str = String(encoded);
  let isV2 = false;
  let body = "";
  if (str.startsWith("aes256gcm2$")) {
    isV2 = true;
    body = str.slice("aes256gcm2$".length);
  } else if (str.startsWith("aes256gcm$")) {
    if (!allowLegacy) {
      throw new Error("legacy unscoped aes256gcm payload rejected");
    }
    body = str.slice("aes256gcm$".length);
  } else {
    throw new Error("unsupported encrypted secret format");
  }

  if (!masterKeyHex) {
    throw new Error("APP_MASTER_KEY secret is not configured on Worker");
  }
  const aadStr = String(aad ?? "");
  if (isV2 && !aadStr) {
    throw new Error("aes256gcm2 decryption requires a non-empty AAD scope");
  }

  const parts = body.split("$");
  if (parts.length !== 2) throw new Error("malformed aes256gcm payload");
  const nonce = base64ToBytes(parts[0]);
  const ct = base64ToBytes(parts[1]);
  if (nonce.length !== 12) throw new Error("invalid AES-GCM nonce length");
  const keyBytes = hexToBytes(masterKeyHex);
  const key = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "AES-GCM" },
    false,
    ["decrypt"]
  );
  const alg = isV2
    ? { name: "AES-GCM", iv: nonce, additionalData: new TextEncoder().encode(aadStr) }
    : { name: "AES-GCM", iv: nonce };
  const plainBuf = await crypto.subtle.decrypt(alg, key, ct);
  return new TextDecoder().decode(plainBuf);
}

const USERNAME_BODY_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"; // 31 unambiguous alphanumeric chars

async function usernameCheckTag(body, domain, masterKeyHex) {
  const fullHex = await hmacHex(String(masterKeyHex || "").trim(), `${domain}:${body}`);
  return fullHex.slice(0, 6);
}

/**
 * Generate a 14-char pure lowercase alphanumeric username with an embedded 6-char HMAC-SHA256 check tag.
 * Format: <8 random [a-z0-9]><6 hex HMAC tag> (no recognizable prefix).
 */
export async function generateChecksummedUsername(domain, masterKeyHex) {
  if (!masterKeyHex) throw new Error("APP_MASTER_KEY secret is not configured on Worker");
  const rnd = crypto.getRandomValues(new Uint8Array(8));
  let body = "";
  for (const b of rnd) {
    body += USERNAME_BODY_ALPHABET[b % USERNAME_BODY_ALPHABET.length];
  }
  const tag = await usernameCheckTag(body, domain, masterKeyHex);
  return body + tag;
}

/**
 * Fast cryptographic checksum verification for a 14-char alphanumeric username.
 * Rejects common guessed names (e.g. admin, root) before touching password comparison.
 */
export async function verifyChecksummedUsername(username, domain, masterKeyHex) {
  if (!masterKeyHex) return false;
  const s = String(username || "").trim();
  if (!/^[a-z0-9]{14}$/.test(s)) return false;
  const body = s.slice(0, 8);
  const tag = s.slice(8, 14);
  const expected = await usernameCheckTag(body, domain, masterKeyHex);
  return constantTimeEqual(tag, expected);
}
