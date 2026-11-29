import { createSession, encrypt, decrypt, hash } from './crypto.js';
export const API = import.meta.env?.VITE_API_URL || 'http://localhost:8081';
export function redact(value) {
  if (Array.isArray(value)) return value.map(redact);
  if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([key, item]) =>
    [key, /^(authorization|access_token|refresh_token|id_token|client_secret|code|code_verifier|privateKey|secretKey|aesKey|key|iv)$/i.test(key)
      ? (key.toLowerCase() === 'authorization' ? 'Bearer [приховано]' : '[приховано]') : redact(item)]));
  return value;
}
export class ApiClient {
  constructor(keycloak, onEntries) { this.keycloak = keycloak; this.onEntries = onEntries; this.entries = []; this.session = null; }
  async request(path, method = 'GET', body, headers = {}) {
    await this.keycloak.updateToken(30);
    if (!this.keycloak.token) throw new Error('Потрібен вхід');
    const sentHeaders = { Authorization: `Bearer ${this.keycloak.token}`, ...headers };
    if (body !== undefined) sentHeaders['Content-Type'] = 'text/plain;charset=UTF-8';
    const entry = { number: this.entries.length + 1, method, url: API + path, requestHeaders: redact(sentHeaders), requestBody: body ?? null, status: '…' };
    this.entries.push(entry); this.onEntries([...this.entries]);
    const start = performance.now();
    try {
      const response = await fetch(entry.url, { method, headers: sentHeaders, body });
      const text = await response.text();
      let result = text; try { result = JSON.parse(text); } catch { /* text/plain */ }
      Object.assign(entry, { status: response.status, duration: Math.round(performance.now() - start), responseHeaders: redact(Object.fromEntries(response.headers)), responseBody: redact(result) });
      this.onEntries([...this.entries]); return { response, text, result };
    } catch (error) {
      Object.assign(entry, { status: 'Мережева помилка', duration: Math.round(performance.now() - start), responseBody: error.message });
      this.onEntries([...this.entries]); throw error;
    }
  }
  async establish() {
    const pub = await this.request('/api/crypto-keys/rsa-public-key');
    if (pub.response.status !== 200) throw new Error(`Публічний ключ: HTTP ${pub.response.status}`);
    const session = await createSession(pub.text);
    const created = await this.request('/api/sessions', 'POST', session.body, { 'x-rsa-id': pub.response.headers.get('x-rsa-id'), 'x-session-id': session.id });
    if (created.response.status !== 200) throw new Error(`Сесія: HTTP ${created.response.status}`);
    delete session.body; this.session = session;
  }
  async exchange(text) {
    if (!this.session) await this.establish();
    for (let attempt = 0; attempt < 2; attempt++) {
      const result = await this.request('/api/messages', 'POST', await encrypt(this.session, text), { 'x-session-id': this.session.id, 'x-hash': await hash(text) });
      if (result.response.status === 440 && attempt === 0) { this.session = null; await this.establish(); continue; }
      if (result.response.status !== 200) throw new Error(`Обмін: HTTP ${result.response.status}`);
      if (result.response.headers.get('x-session-id') !== this.session.id) throw new Error('Невірна сесія відповіді');
      const reply = await decrypt(this.session, result.text);
      if (await hash(reply) !== result.response.headers.get('x-hash')) throw new Error('SHA-256 відповіді не збігається');
      return { text: reply, renewed: attempt === 1, id: this.session.id };
    }
  }
}
