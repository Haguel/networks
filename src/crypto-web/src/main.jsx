import React, { useState } from 'react';
import { createRoot } from 'react-dom/client';
import Keycloak from 'keycloak-js';
import { ApiClient } from './api.js';
import './style.css';

const keycloak = new Keycloak({ url: import.meta.env.VITE_KEYCLOAK_URL || 'http://localhost:8080', realm: 'oidc-lab', clientId: 'lab-spa' });
const redirectUri = window.location.origin + '/';
function App() {
  const [entries, setEntries] = useState([]);
  const [client] = useState(() => new ApiClient(keycloak, setEntries));
  const [message, setMessage] = useState('Перевірка захищеного обміну');
  const [reply, setReply] = useState(null); const [sessions, setSessions] = useState(null);
  const [error, setError] = useState(''); const [busy, setBusy] = useState(false);
  async function run(action) { setBusy(true); setError(''); try { await action(); } catch (e) { setError(e.message); } finally { setBusy(false); } }
  return <main><header><div><span className="eyebrow">Лабораторна робота №8</span><h1>Захищений обмін повідомленнями</h1></div>
    {keycloak.authenticated && <div><strong>{keycloak.idTokenParsed?.name || keycloak.idTokenParsed?.preferred_username}</strong><button className="secondary" onClick={() => keycloak.logout({ redirectUri })}>Вийти</button></div>}</header>
    {!keycloak.authenticated ? <section><h2>Вхід до системи</h2><p>Увійдіть або створіть обліковий запис, щоб надіслати повідомлення й переглянути криптографічні сесії.</p><div className="actions"><button onClick={() => keycloak.login({ redirectUri })}>Увійти</button><button className="secondary" onClick={() => keycloak.register({ redirectUri })}>Зареєструватися</button></div><p className="muted">OpenID Connect · Keycloak · Authorization Code із PKCE S256</p></section> : <>
      <section><h2>Надіслати повідомлення</h2><label htmlFor="message">Текст повідомлення</label><textarea id="message" value={message} onChange={e => setMessage(e.target.value)} rows="2" maxLength="32000" />
        <div className="actions"><button disabled={busy || !message.trim()} onClick={() => run(async () => setReply(await client.exchange(message)))}>Надіслати</button><button className="secondary" disabled={busy} onClick={() => run(async () => { const r = await client.request('/api/sessions'); if(r.response.status!==200) throw new Error(`Сесії: HTTP ${r.response.status}`); setSessions(r.result); })}>Оновити список сесій</button></div>
        {error && <p role="alert" className="error">{error}</p>}{reply && <div className="reply"><h3>Розшифрована відповідь</h3><p>{reply.text}</p><p className="muted">SHA-256 перевірено · Session ID: {reply.id}</p>{reply.renewed && <p>HTTP 440: створено нову сесію та повторно надіслано те саме повідомлення.</p>}</div>}</section>
      {sessions && <section><h2>Криптографічні сесії</h2><table><thead><tr><th>Session ID</th><th>valid</th><th>expiredAt (UTC)</th></tr></thead><tbody>{sessions.map(s => <tr key={s.id}><td>{s.id}</td><td>{String(s.valid)}</td><td>{s.expiredAt}</td></tr>)}</tbody></table></section>}
      <section><div className="section-heading"><h2>HTTP-обмін із сервером</h2><span>{entries.length} запитів</span></div><p className="muted">Записи в порядку надсилання. Токени та ключі приховано.</p>
      {!entries.length && <p>Надішліть повідомлення або завантажте сесії.</p>}
      {entries.map(e => <details key={e.number}><summary><span>#{e.number} {e.method} {e.url}</span><b className={e.status >= 400 ? 'error' : 'status'}>{e.status}</b><small>{e.duration !== undefined && `${e.duration} мс`}</small></summary><div className="http-pair"><div><h3>Запит</h3><pre>{JSON.stringify({ headers: e.requestHeaders, body: e.requestBody }, null, 2)}</pre></div><div><h3>Відповідь</h3><pre>{JSON.stringify({ headers: e.responseHeaders, body: e.responseBody }, null, 2)}</pre></div></div></details>)}</section>
    </>}<footer>RSA-OAEP SHA-256 · AES-256-GCM · SHA-256</footer></main>;
}
async function start() {
  await keycloak.init({ flow: 'standard', pkceMethod: 'S256', checkLoginIframe: false, responseMode: 'fragment' });
  if (window.location.pathname === '/account' && !keycloak.authenticated) { await keycloak.login({ redirectUri }); return; }
  keycloak.onAuthRefreshError = () => keycloak.login({ redirectUri });
  createRoot(document.getElementById('root')).render(<App />);
}
start().catch(error => { document.getElementById('root').textContent = `Помилка запуску: ${error.message}`; });
