// Runs the SPA's actual API/crypto modules against the live API using a service token.
// Browser registration and user login must be checked separately in the UI.
import { readFile } from 'node:fs/promises';
import assert from 'node:assert/strict';
import { ApiClient, redact } from '../src/crypto-web/src/api.js';

const env = Object.fromEntries((await readFile('.env', 'utf8')).split(/\r?\n/).filter(x => x.includes('=')).map(x => { const i=x.indexOf('='); return [x.slice(0,i),x.slice(i+1)]; }));
const response = await fetch('http://localhost:8080/realms/oidc-lab/protocol/openid-connect/token', {
  method:'POST', headers:{ Authorization:'Basic '+Buffer.from('lab-console:'+env.LAB_CONSOLE_CLIENT_SECRET).toString('base64'), 'Content-Type':'application/x-www-form-urlencoded' }, body:'grant_type=client_credentials'
});
assert.equal(response.status,200);
const {access_token} = await response.json();
const claims=JSON.parse(Buffer.from(access_token.split('.')[1],'base64url'));
assert.ok(claims.aud.includes('lab-api'));
const client = new ApiClient({ token:access_token, updateToken:async()=>false }, () => {});
const input='React crypto module: український текст 🔐';
const first=await client.exchange(input);
assert.ok(first.text.includes(input));assert.equal(first.renewed,false);
console.log('SPA crypto/API modules -> real Java API: HTTP 200, reply SHA-256 verified');
console.log('Session ID:',first.id);console.log('Decrypted reply:',first.text);
await new Promise(resolve=>setTimeout(resolve,6000));
const second=await client.exchange(input);
assert.ok(second.text.includes(input));assert.equal(second.renewed,true);assert.notEqual(first.id,second.id);
console.log('After 6 seconds: HTTP 440 -> new crypto session -> retry HTTP 200');
console.log('Session ID:',second.id);console.log('Decrypted reply:',second.text);
const sessions=await client.request('/api/sessions');assert.equal(sessions.response.status,200);
assert.equal(sessions.result.find(s=>s.id===first.id).valid,false);
assert.equal(sessions.result.find(s=>s.id===second.id).valid,true);
const expected=[200,200,200,440,200,200,200,200];
assert.deepEqual(client.entries.map(e=>e.status),expected);
for(const entry of client.entries){
  assert.equal(entry.requestHeaders.Authorization,'Bearer [приховано]');
  assert.ok(!JSON.stringify(entry).includes(access_token));
  console.log(JSON.stringify(redact(entry)));
}
console.log('ALL LIVE SPA MODULE CHECKS PASSED (service-account token; browser user login requires a separate UI check)');
