import test from 'node:test';
import assert from 'node:assert/strict';
import { createSession, encrypt, decrypt, hash, base64, unbase64 } from '../src/crypto.js';
import { redact } from '../src/api.js';

test('session wire format matches Java: RSA-OAEP SHA-256, 61-byte payload, UUID, AES-256 and IV', async () => {
  const rsa = await crypto.subtle.generateKey({name:'RSA-OAEP',modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['encrypt','decrypt']);
  const session=await createSession(base64(await crypto.subtle.exportKey('spki',rsa.publicKey)));
  const inner=await crypto.subtle.decrypt({name:'RSA-OAEP'},rsa.privateKey,unbase64(session.body));
  const payload=unbase64(new TextDecoder().decode(inner));
  assert.equal(payload.length,61); assert.equal(payload[0],1);
  assert.equal(Array.from(payload.slice(1,17),x=>x.toString(16).padStart(2,'0')).join(''),session.id.replaceAll('-',''));
  assert.deepEqual(payload.slice(49),session.iv); assert.equal(session.iv[0]&0x80,0);
  const serverKey=await crypto.subtle.importKey('raw',payload.slice(17,49),'AES-GCM',false,['encrypt','decrypt']);
  const first=unbase64(await encrypt(session,'Тест 🔐'));
  const plain=await crypto.subtle.decrypt({name:'AES-GCM',iv:first.slice(0,12)},serverKey,first.slice(12));
  assert.equal(new TextDecoder().decode(plain),'Тест 🔐');
  const second=unbase64(await encrypt(session,'Тест 🔐'));
  assert.notDeepEqual(first.slice(0,12),second.slice(0,12));
  const nonce=session.iv.slice(); nonce[0]|=0x80;
  const ciphertext=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv:nonce},serverKey,new TextEncoder().encode('Відповідь')));
  const response=new Uint8Array(12+ciphertext.length);response.set(nonce);response.set(ciphertext,12);
  assert.equal(await decrypt(session,base64(response)),'Відповідь');
  response[response.length-1]^=1; await assert.rejects(()=>decrypt(session,base64(response)));
  await assert.rejects(()=>decrypt(session,base64(first)));
});
test('SHA-256 uses exact UTF-8 plaintext', async () => {
  assert.equal(await hash('abc'),'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  assert.notEqual(await hash('Тест'),await hash('Тест '));
});
test('HTTP log recursively masks tokens and keys without changing request data', () => {
  const data={Authorization:'Bearer secret',nested:{client_secret:'secret',aesKey:'secret'},body:'ciphertext'};
  const masked=redact(data);assert.equal(masked.Authorization,'Bearer [приховано]');
  assert.equal(masked.nested.client_secret,'[приховано]');assert.equal(masked.nested.aesKey,'[приховано]');
  assert.equal(masked.body,'ciphertext');assert.equal(data.Authorization,'Bearer secret');
});
