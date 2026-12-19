/**
 * RFC 2104 HMAC-SHA256 / HMAC-SHA512 Compute & Constant-Time Verifier.
 * Supports Generic, Stripe (`t=<ts>,v1=<hex>`), and Polar / Standard Webhooks (`v1,<base64>`).
 * Uses standard Web Crypto API (`globalThis.crypto.subtle`) — Node 18+ & modern browsers.
 * Zero-dependency ES module.
 */

const textEncoder = new TextEncoder();

const SUPPORTED_ALGORITHMS = new Set(['SHA-256', 'SHA-512']);
const SUPPORTED_ENCODINGS = new Set(['hex', 'base64']);

function bytesToHex(bytes) {
  let hex = '';
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

function bytesToBase64(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return globalThis.btoa(binary);
}

function base64ToBytes(b64) {
  const binary = globalThis.atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/**
 * Constant-time equality check over UTF-8 strings or Uint8Arrays.
 * @param {string|Uint8Array} a
 * @param {string|Uint8Array} b
 * @returns {boolean}
 */
export function constantTimeEqual(a, b) {
  const bytesA = typeof a === 'string' ? textEncoder.encode(a) : a;
  const bytesB = typeof b === 'string' ? textEncoder.encode(b) : b;

  if (!(bytesA instanceof Uint8Array) || !(bytesB instanceof Uint8Array)) {
    return false;
  }

  const maxLen = Math.max(bytesA.length, bytesB.length);
  let diff = bytesA.length ^ bytesB.length;

  for (let i = 0; i < maxLen; i += 1) {
    const va = i < bytesA.length ? bytesA[i] : 0;
    const vb = i < bytesB.length ? bytesB[i] : 0;
    diff |= va ^ vb;
  }

  return diff === 0;
}

let cachedSubtle = null;

async function getSubtleCrypto() {
  if (cachedSubtle) return cachedSubtle;
  if (globalThis.crypto?.subtle) {
    cachedSubtle = globalThis.crypto.subtle;
    return cachedSubtle;
  }
  if (typeof process !== 'undefined' && process.versions?.node) {
    const nodeCrypto = await import('node:crypto');
    if (nodeCrypto.webcrypto?.subtle) {
      cachedSubtle = nodeCrypto.webcrypto.subtle;
      return cachedSubtle;
    }
  }
  throw new Error('Web Crypto API (crypto.subtle) is not available in this runtime.');
}

/**
 * Computes an HMAC digest using Web Crypto API (`crypto.subtle`).
 * @param {string} payload
 * @param {string|Uint8Array} secret
 * @param {'SHA-256'|'SHA-512'} [algorithm='SHA-256']
 * @param {'hex'|'base64'} [encoding='hex']
 * @returns {Promise<string>}
 */
export async function computeHmac(payload, secret, algorithm = 'SHA-256', encoding = 'hex') {
  const alg = String(algorithm).toUpperCase();
  const enc = String(encoding).toLowerCase();

  if (!SUPPORTED_ALGORITHMS.has(alg)) {
    throw new Error(`Unsupported HMAC algorithm "${algorithm}". Use SHA-256 or SHA-512.`);
  }
  if (!SUPPORTED_ENCODINGS.has(enc)) {
    throw new Error(`Unsupported HMAC encoding "${encoding}". Use hex or base64.`);
  }

  const subtle = await getSubtleCrypto();

  const keyBytes = secret instanceof Uint8Array ? secret : textEncoder.encode(String(secret ?? ''));
  const dataBytes = textEncoder.encode(String(payload ?? ''));

  const cryptoKey = await subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: { name: alg } },
    false,
    ['sign'],
  );

  const signatureBuffer = await subtle.sign('HMAC', cryptoKey, dataBytes);
  const sigBytes = new Uint8Array(signatureBuffer);

  return enc === 'base64' ? bytesToBase64(sigBytes) : bytesToHex(sigBytes);
}

/**
 * Verifies an HMAC signature in constant time.
 * Modes:
 * - 'generic': HMAC(payload) compared to signature (optional 'sha256='/'sha512=' prefix supported).
 * - 'stripe': Parses `t=<ts>,v1=<hex>` header (or uses explicit `timestamp` + `signature`) and verifies HMAC-SHA256(`${ts}.${payload}`).
 * - 'polar': Standard Webhooks (`webhook-id.webhook-timestamp.payload`, base64, `whsec_` base64 secret supported, `v1,<base64>` header supported).
 */
export async function verifyHmac({
  payload,
  secret,
  signature,
  algorithm = 'SHA-256',
  encoding = 'hex',
  mode = 'generic',
  timestamp = '',
  webhookId = '',
}) {
  const normalizedMode = String(mode).toLowerCase();
  const sigInput = String(signature ?? '').trim();

  if (!sigInput) {
    return { valid: false, computed: null, algorithm, encoding, mode: normalizedMode };
  }

  if (normalizedMode === 'stripe') {
    let ts = String(timestamp ?? '').trim();
    const candidates = [];

    if (sigInput.includes('=') && (sigInput.includes(',') || sigInput.startsWith('v1=') || sigInput.startsWith('t='))) {
      for (const part of sigInput.split(',')) {
        const [k, v] = part.trim().split('=');
        if (k === 't' && v && !ts) ts = v;
        if (k === 'v1' && v) candidates.push(v.toLowerCase());
      }
    } else {
      candidates.push(sigInput.toLowerCase());
    }

    const signedPayload = ts ? `${ts}.${payload}` : String(payload ?? '');
    const computed = await computeHmac(signedPayload, secret, 'SHA-256', 'hex');
    const valid = candidates.some((cand) => constantTimeEqual(cand, computed));

    return { valid, computed, algorithm: 'SHA-256', encoding: 'hex', mode: 'stripe' };
  }

  if (normalizedMode === 'polar') {
    const enc = encoding === 'hex' ? 'base64' : encoding;
    let keyMaterial = secret;
    if (typeof secret === 'string' && secret.startsWith('whsec_')) {
      keyMaterial = base64ToBytes(secret.slice(6));
    }

    const signedPayload = webhookId
      ? `${webhookId}.${timestamp}.${payload}`
      : timestamp
        ? `${timestamp}.${payload}`
        : String(payload ?? '');

    const computed = await computeHmac(signedPayload, keyMaterial, algorithm, enc);

    const candidates = sigInput
      .split(/\s+/)
      .filter(Boolean)
      .map((token) => (token.startsWith('v1,') ? token.slice(3) : token));

    const valid = candidates.some((cand) => constantTimeEqual(cand, computed));
    return { valid, computed, algorithm, encoding: enc, mode: 'polar' };
  }

  // Generic mode
  const computed = await computeHmac(payload, secret, algorithm, encoding);
  let normalizedSig = sigInput;
  if (/^sha(?:256|512)=/i.test(normalizedSig)) {
    normalizedSig = normalizedSig.replace(/^sha(?:256|512)=/i, '');
  }
  if (String(encoding).toLowerCase() === 'hex') {
    normalizedSig = normalizedSig.toLowerCase();
  }

  const valid = constantTimeEqual(normalizedSig, computed);
  return { valid, computed, algorithm, encoding, mode: 'generic' };
}
