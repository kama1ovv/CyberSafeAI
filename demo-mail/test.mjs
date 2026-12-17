import { DatabaseSync } from 'node:sqlite';
import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';
import worker from './worker.mjs';

const db = new DatabaseSync(':memory:');
db.exec(readFileSync(new URL('schema.sql', import.meta.url), 'utf8'));
const env = {
  SENDER: 'demo@example.org', BREVO_KEY:'fake', OTP_SECRET:'local-test-secret',
  DB: { prepare(sql) {
    const stmt = db.prepare(sql);
    return {bind(...values){return {first:()=>stmt.get(...values), run:()=>stmt.run(...values)}}};
  }}
};
let count=0, pin='', fail=false;
globalThis.fetch = async (url, init) => {
  assert.equal(url, 'https://api.brevo.com/v3/smtp/email');
  assert.equal(init.redirect, 'manual');
  const data=JSON.parse(init.body);
  assert.ok(!data.subject.includes('CUSTOM'));
  pin=data.textContent.match(/\b[0-9]{6}\b/)[0];
  assert.ok(data.htmlContent.includes(pin));
  count++;
  return new Response('',{status:fail?400:201});
};
const nonce = () => crypto.randomUUID().replaceAll('-','').repeat(2);
const base = {purpose:'register',email:'test@example.com',id:nonce()};
const post = async (path, data, ip='192.0.2.1') => {
  const body=JSON.stringify(data);
  return worker.fetch(new Request('https://example.org/'+path,{method:'POST',body,headers:{
    'content-type':'application/json','content-length':String(Buffer.byteLength(body)),'cf-connecting-ip':ip
  }}),env);
};
const send = async (d,ip) => (await post('send',d,ip)).status;
const verify = async (d,code) => (await (await post('verify',{...d,code})).json()).ok;
assert.equal(await send({...base,purpose:'custom'}),400);
assert.equal(await send({...base,email:'not-an-email'}),400);
assert.equal(await send({...base,subject:'CUSTOM'}),200);
assert.equal(await send({...base,id:nonce()}),429);
assert.equal(await verify({...base,purpose:'reset'},pin),false);
assert.equal(await verify({...base,email:'other@example.com'},pin),false);
assert.equal(await verify(base,pin),true);
assert.equal(await verify(base,pin),false);
const reset={...base,id:nonce(),purpose:'reset',email:'reset@example.com'};
assert.equal(await send(reset),200);
for(let i=0;i<5;i++)assert.equal(await verify(reset,pin==='000000'?'000001':'000000'),false);
assert.equal(await verify(reset,pin),false);
const change={...base,id:nonce(),purpose:'change',email:'change@example.com'};
assert.equal(await send(change),200);
db.exec('UPDATE codes SET issued=issued-600');
assert.equal(await verify(change,pin),false);
fail=true;
assert.equal(await send({...base,id:nonce()}),502);
fail=false;
for(let i=4;i<10;i++)assert.equal(await send({...base,id:nonce(),email:'test'+i+'@example.com'}),200);
assert.equal(await send({...base,id:nonce(),email:'extra@example.com'}),429);
for(let i=10;i<49;i++)assert.equal(await send({...base,id:nonce(),email:'test'+i+'@example.com'},'192.0.2.'+i),200);
const last=await Promise.all([50,51].map(i=>send({...base,id:nonce(),email:'test'+i+'@example.com'},'192.0.2.'+i)));
assert.deepEqual(last.sort(),[200,429]);
assert.equal(count,50);
assert.ok(!JSON.stringify(db.prepare('SELECT * FROM codes').all()).includes('example.com'));
await worker.scheduled({scheduledTime:Date.now()+86400001},env);
assert.equal(db.prepare('SELECT count(*) n FROM codes').get().n,0);
const alias = {...base, email:'first.last+demo@gmail.com'};
for (let i=0; i<5; i++) {
  assert.equal(await send({...alias,id:nonce()}),200);
  assert.equal(await send({...alias,email:'firstlast@googlemail.com',id:nonce()}),429);
  db.exec('UPDATE codes SET issued=issued-91');
}
assert.equal(await send({...alias,id:nonce()}),429);
assert.equal(count,55);
console.log('Passed: mailbox aliases, five per address, mail format, purpose, address, replay, attempts, expiry, cooldown, provider failure, IP, 50 sends, expiry cleanup.');
