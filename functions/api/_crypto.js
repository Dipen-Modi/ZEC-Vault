// Web Crypto AES-256-GCM & Constant-Time Secret Comparison for Cloudflare Workers

function hexToBytes(hex) {
  const clean = (hex || '').trim();
  if (clean.length !== 64) {
    throw new Error('ENCRYPTION_SECRET_KEY must be a 64-character hex string (32 bytes).');
  }
  const bytes = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    bytes[i] = parseInt(clean.substr(i * 2, 2), 16);
  }
  return bytes;
}

function bytesToBase64(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64ToBytes(b64) {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function importAesKey(hexKey, usages) {
  const raw = hexToBytes(hexKey);
  return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, usages);
}

export async function encryptPassword(plainText, hexKey) {
  const key = await importAesKey(hexKey, ['encrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encoded = new TextEncoder().encode(plainText);
  const cipherBuffer = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, encoded);
  return {
    cipherB64: bytesToBase64(new Uint8Array(cipherBuffer)),
    ivB64: bytesToBase64(iv),
  };
}

export async function decryptPassword(cipherB64, ivB64, hexKey) {
  if (!cipherB64 || !ivB64) return null;
  const key = await importAesKey(hexKey, ['decrypt']);
  const iv = base64ToBytes(ivB64);
  const cipherBytes = base64ToBytes(cipherB64);
  const plainBuffer = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, cipherBytes);
  return new TextDecoder().decode(plainBuffer);
}

export function verifyAdminSecret(provided, expected) {
  if (!provided || !expected) return false;
  const a = new TextEncoder().encode(String(provided).trim());
  const b = new TextEncoder().encode(String(expected).trim());
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export function extractStudentId(rawInput) {
  if (!rawInput) return '';
  let s = String(rawInput).trim().toLowerCase();
  if (s.includes('@')) {
    s = s.split('@')[0];
  }
  s = s.replace(/^stum/i, '');
  const digits = s.replace(/\D/g, '');
  return digits;
}

export function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store, no-cache, must-revalidate',
    },
  });
}
