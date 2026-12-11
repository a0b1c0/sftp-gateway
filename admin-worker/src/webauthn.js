import { base64ToBytes, constantTimeEqual, newId } from "./crypto.js";
import { uuidBlob, xsqldQuery } from "./xsqld.js";

const CHALLENGE_TTL_MS = 5 * 60 * 1000; // 5 minutes

export function bytesToBase64Url(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlToBytes(str) {
  const s = String(str || "").replace(/-/g, "+").replace(/_/g, "/");
  const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
  return base64ToBytes(s + pad);
}

function bytesEqual(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

async function sha256(bytes) {
  const buf = await crypto.subtle.digest("SHA-256", bytes);
  return new Uint8Array(buf);
}

function concatBytes(a, b) {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

/**
 * Convert ASN.1 DER encoded ECDSA signature to IEEE P1363 (r || s, 64 bytes for P-256).
 */
export function derToP1363(der, componentLen = 32) {
  if (der.length < 8 || der[0] !== 0x30) {
    throw new Error("invalid DER signature header");
  }
  let offset = 2;
  if (der[1] & 0x80) {
    const lenBytes = der[1] & 0x7f;
    offset = 2 + lenBytes;
  }
  if (offset >= der.length) {
    throw new Error("truncated DER signature");
  }

  const readInt = () => {
    if (offset + 2 > der.length || der[offset] !== 0x02) {
      throw new Error("expected ASN.1 INTEGER");
    }
    offset += 1;
    const len = der[offset];
    offset += 1;
    if (len === 0 || offset + len > der.length) {
      throw new Error("truncated ASN.1 INTEGER in DER signature");
    }
    let slice = der.slice(offset, offset + len);
    offset += len;
    while (slice.length > 0 && slice[0] === 0x00) {
      slice = slice.slice(1);
    }
    if (slice.length > componentLen) {
      throw new Error("ECDSA integer component exceeds curve size");
    }
    const padded = new Uint8Array(componentLen);
    padded.set(slice, componentLen - slice.length);
    return padded;
  };

  const r = readInt();
  const s = readInt();
  return concatBytes(r, s);
}

function parseAuthData(authData) {
  if (authData.length < 37) {
    throw new Error("authenticatorData too short");
  }
  const rpIdHash = authData.slice(0, 32);
  const flags = authData[32];
  const userPresent = (flags & 0x01) !== 0;
  const userVerified = (flags & 0x04) !== 0;
  const view = new DataView(authData.buffer, authData.byteOffset, authData.byteLength);
  const signCount = view.getUint32(33, false);
  return { rpIdHash, flags, userPresent, userVerified, signCount };
}

async function importSpkiKey(spkiBytes, alg) {
  if (alg === -7) {
    return crypto.subtle.importKey(
      "spki",
      spkiBytes,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"]
    );
  }
  if (alg === -257) {
    return crypto.subtle.importKey(
      "spki",
      spkiBytes,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"]
    );
  }
  throw new Error(`unsupported COSE algorithm: ${alg} (supported: -7 ES256, -257 RS256)`);
}

export async function issueChallenge(env, kind) {
  const now = Date.now();
  // Clean up expired challenges opportunistically
  await xsqldQuery(env, "DELETE FROM webauthn_challenges WHERE expires_at < ?", [now]);
  const challenge = bytesToBase64Url(crypto.getRandomValues(new Uint8Array(32)));
  const id = newId();
  await xsqldQuery(
    env,
    "INSERT INTO webauthn_challenges (id, challenge, kind, expires_at) VALUES (?, ?, ?, ?)",
    [uuidBlob(id), challenge, kind, now + CHALLENGE_TTL_MS]
  );
  return challenge;
}

async function consumeChallenge(env, challenge, expectedKind) {
  const now = Date.now();
  // Single atomic DELETE eliminates TOCTOU replay race conditions
  const { affected } = await xsqldQuery(
    env,
    "DELETE FROM webauthn_challenges WHERE challenge = ? AND kind = ? AND expires_at >= ?",
    [challenge, expectedKind, now]
  );
  if (affected !== 1) {
    throw new Error("invalid, expired, or already-used WebAuthn challenge");
  }
}

export async function verifyRegistration(env, url, body) {
  const name = String(body.name || "").trim() || "Passkey 设备";
  const credentialId = String(body.credential_id || "").trim();
  const clientDataB64 = String(body.client_data_json || "").trim();
  const authDataB64 = String(body.authenticator_data || "").trim();
  const spkiB64 = String(body.public_key_spki || "").trim();
  const alg = Number(body.alg);
  const transports = Array.isArray(body.transports) ? body.transports.join(",") : "";

  if (!credentialId || !clientDataB64 || !authDataB64 || !spkiB64) {
    throw new Error("missing required WebAuthn registration fields");
  }

  const clientDataBytes = base64UrlToBytes(clientDataB64);
  const clientData = JSON.parse(new TextDecoder().decode(clientDataBytes));
  if (clientData.type !== "webauthn.create") {
    throw new Error("unexpected clientData type");
  }
  if (!constantTimeEqual(clientData.origin, url.origin)) {
    throw new Error(`origin mismatch: got ${clientData.origin}, expected ${url.origin}`);
  }
  await consumeChallenge(env, clientData.challenge, "register");

  const authDataBytes = base64UrlToBytes(authDataB64);
  const parsed = parseAuthData(authDataBytes);
  const expectedRpHash = await sha256(new TextEncoder().encode(url.hostname));
  if (!bytesEqual(parsed.rpIdHash, expectedRpHash)) {
    throw new Error("rpIdHash mismatch");
  }
  if (!parsed.userPresent) {
    throw new Error("user presence flag not set");
  }

  // Validate SPKI public key can be imported by WebCrypto
  const spkiBytes = base64UrlToBytes(spkiB64);
  await importSpkiKey(spkiBytes, alg);

  const id = newId();
  const now = Date.now();
  await xsqldQuery(
    env,
    `INSERT INTO admin_passkeys
     (id, credential_id, name, public_key_spki, alg, sign_count, transports, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    [uuidBlob(id), credentialId, name, spkiB64, alg, parsed.signCount, transports, now]
  );

  return { id, name, credential_id: credentialId, alg };
}

export async function verifyAuthentication(env, url, body) {
  const credentialId = String(body.credential_id || "").trim();
  const clientDataB64 = String(body.client_data_json || "").trim();
  const authDataB64 = String(body.authenticator_data || "").trim();
  const sigB64 = String(body.signature || "").trim();

  if (!credentialId || !clientDataB64 || !authDataB64 || !sigB64) {
    throw new Error("missing required WebAuthn assertion fields");
  }

  const clientDataBytes = base64UrlToBytes(clientDataB64);
  const clientData = JSON.parse(new TextDecoder().decode(clientDataBytes));
  if (clientData.type !== "webauthn.get") {
    throw new Error("unexpected clientData type");
  }
  if (!constantTimeEqual(clientData.origin, url.origin)) {
    throw new Error(`origin mismatch: got ${clientData.origin}, expected ${url.origin}`);
  }
  await consumeChallenge(env, clientData.challenge, "login");

  const { rows } = await xsqldQuery(
    env,
    "SELECT id, name, public_key_spki, alg, sign_count FROM admin_passkeys WHERE credential_id = ? LIMIT 1",
    [credentialId]
  );
  const keyRow = rows[0];
  if (!keyRow) {
    throw new Error("unknown passkey credential");
  }

  const authDataBytes = base64UrlToBytes(authDataB64);
  const parsed = parseAuthData(authDataBytes);
  const expectedRpHash = await sha256(new TextEncoder().encode(url.hostname));
  if (!bytesEqual(parsed.rpIdHash, expectedRpHash)) {
    throw new Error("rpIdHash mismatch");
  }
  if (!parsed.userPresent) {
    throw new Error("user presence flag not set");
  }

  const prevCount = Number(keyRow.sign_count || 0);
  if ((parsed.signCount > 0 || prevCount > 0) && parsed.signCount <= prevCount) {
    throw new Error("authenticator signCount did not increment (possible cloned key)");
  }

  const alg = Number(keyRow.alg);
  const spkiBytes = base64UrlToBytes(keyRow.public_key_spki);
  const cryptoKey = await importSpkiKey(spkiBytes, alg);

  const clientDataHash = await sha256(clientDataBytes);
  const signedData = concatBytes(authDataBytes, clientDataHash);
  const rawSig = base64UrlToBytes(sigB64);

  let valid = false;
  if (alg === -7) {
    const p1363 = derToP1363(rawSig, 32);
    valid = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      cryptoKey,
      p1363,
      signedData
    );
  } else if (alg === -257) {
    valid = await crypto.subtle.verify(
      { name: "RSASSA-PKCS1-v1_5" },
      cryptoKey,
      rawSig,
      signedData
    );
  }

  if (!valid) {
    throw new Error("Passkey cryptographic signature verification failed");
  }

  const now = Date.now();
  await xsqldQuery(
    env,
    "UPDATE admin_passkeys SET sign_count = ?, last_used_at = ? WHERE id = ?",
    [Math.max(parsed.signCount, prevCount), now, uuidBlob(keyRow.id)]
  );

  return { id: keyRow.id, name: keyRow.name, userVerified: parsed.userVerified };
}
