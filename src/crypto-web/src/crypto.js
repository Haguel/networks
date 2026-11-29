const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });
export const base64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes)));
export const unbase64 = value => Uint8Array.from(atob(value), c => c.charCodeAt(0));
export async function hash(text) {
  return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(text))), b => b.toString(16).padStart(2, '0')).join('');
}
export async function createSession(publicKey) {
  const raw = crypto.getRandomValues(new Uint8Array(32));
  const iv = new Uint8Array(12); crypto.getRandomValues(iv.subarray(0, 4)); iv[0] &= 0x7f;
  const id = crypto.randomUUID();
  const payload = new Uint8Array(61); payload[0] = 1;
  payload.set(id.replaceAll('-', '').match(/../g).map(x => parseInt(x, 16)), 1);
  payload.set(raw, 17); payload.set(iv, 49);
  const rsa = await crypto.subtle.importKey('spki', unbase64(publicKey), { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);
  const body = base64(await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, rsa, encoder.encode(base64(payload))));
  const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
  raw.fill(0); payload.fill(0);
  return { id, iv, key, counter: 0n, body };
}
export async function encrypt(session, text) {
  if (encoder.encode(text).length > 65536) throw new Error('Повідомлення перевищує 65536 байтів UTF-8');
  if (session.counter >= 2n ** 63n) throw new Error('Лічильник AES вичерпано');
  const nonce = session.iv.slice(); new DataView(nonce.buffer).setBigUint64(4, session.counter++);
  const encrypted = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce, tagLength: 128 }, session.key, encoder.encode(text)));
  const bytes = new Uint8Array(12 + encrypted.length); bytes.set(nonce); bytes.set(encrypted, 12);
  return base64(bytes);
}
export async function decrypt(session, value) {
  const bytes = unbase64(value);
  if (bytes.length < 28 || !(bytes[0] & 0x80) || (bytes[0] & 0x7f) !== session.iv[0]
      || bytes.slice(1, 4).some((x, i) => x !== session.iv[i + 1])) throw new Error('Невірний nonce відповіді');
  return decoder.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.slice(0, 12), tagLength: 128 }, session.key, bytes.slice(12)));
}
