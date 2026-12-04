const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const root = path.resolve(__dirname, '..');
function mount(name, task) {
  const source = fs.readFileSync(path.join(root, 'src/views', name + '.vue'), 'utf8');
  const script = source.match(/<script>([\s\S]*?)<\/script>/)[1].replace(/import (\w+) from "[^"]+";/g, 'const $1 = {};').replace('export default', 'module.exports =');
  const context = { module: { exports: {} }, Date, Set, Number, URL, clearInterval };
  vm.runInNewContext(script, context);
  const component = context.module.exports;
  const s = { ...component.data(), task, $t: key => key, $set: (o,k,v) => o[k] = v };
  for (const [k,v] of Object.entries(component.methods || {})) s[k] = v.bind(s);
  for (const [k,v] of Object.entries(component.computed || {})) Object.defineProperty(s,k,{get:v.bind(s)});
  return { s, component, template: source.split('<script>')[0] };
}
test('feeds load bounded metadata separately, default off and never infer healthy enforcement', async () => {
  const calls = [];
  const { s } = mount('Feeds', async (...args) => { calls.push(args); return { feeds: [{id:'test', count:100000}], runtime:{} }; });
  await s.load();
  assert.equal(calls[0][0], 'list-feeds');
  assert.equal(JSON.stringify(calls[0][1]), '{}');
  assert.equal(s.feeds.length, 1);
  assert.equal(s.form.enabled, false);
  assert.equal(s.form.enforce, false);
  assert.equal(s.runtimeState({}), 'feeds.unknown');
  assert.equal(s.runtimeState({state:'applied'}), 'feeds.unknown');
  assert.equal(s.runtimeState({state:'unknown', checked_at:1}), 'feeds.unknown');
  assert.equal(s.runtimeState({state:'applied', checked_at:1, error:'bad'}), 'feeds.failed');
});
test('feed editor explicitly submits only contracted fields and reads back after each mutation', async () => {
  const calls = [];
  const {s, template} = mount('Feeds', async (action, data) => { calls.push({action,data}); return {feeds:[]}; });
  s.form.id = 'test'; s.form.url = 'https://example.org/list.txt';
  await s.save();
  assert.equal(calls[0].action, 'configure-feed');
  assert.equal(JSON.stringify(calls[0].data), JSON.stringify({id:'test',url:'https://example.org/list.txt',enabled:false,enforce:false,interval:14400,max_age:86400}));
  assert.equal(calls[1].action, 'list-feeds');
  s.edit({id:'test',url:'https://example.org/list.txt',enabled:true,enforce:true,interval:300,max_age:600,token:'SECRET',revision:99});
  assert.equal(Object.hasOwn(s.form, 'token'), false);
  assert.equal(s.form.enforce, true);
  assert.equal(s.editing, true);
  await s.refresh('test'); await s.remove('test');
  assert.equal(JSON.stringify(calls.slice(2)), JSON.stringify([{action:'refresh-feed',data:{id:'test'}},{action:'list-feeds',data:{}},{action:'remove-feed',data:{id:'test'}},{action:'list-feeds',data:{}}]));
  s.reset(); assert.equal(s.form.enforce, false); assert.equal(s.form.enabled, false);
  assert.match(template, /feeds.enforceWarning/);
  assert.match(template, /NsDangerDeleteModal/);
  assert.match(template, /:disabled="busy \|\| editing"/);
  assert.doesNotMatch(template, /feed\.token|v-html|JSON.stringify/);
});
test('feeds reject invalid editor values without writes and localize errors without backend leakage', async () => {
  const calls = [];
  const {s} = mount('Feeds', async (...args) => { calls.push(args); throw Error('SECRET https://credentials'); });
  for (const change of [{id:'BAD'}, {url:'http://example.org'}, {url:'https://user:pass@example.org'}, {url:'https://example.org/?token=x'}, {interval:299}, {max_age:10}, {max_age:604801}]) {
    s.reset(); Object.assign(s.form,{id:'test',url:'https://example.org/list'},change); await s.save();
    assert.equal(calls.length, 0, JSON.stringify(change)); assert.equal(s.error, 'feeds.invalid');
  }
  await s.load(); assert.equal(s.error, 'feeds.requestFailed');
});
test('feeds stale, disabled and expiry remain distinct from enforcement', () => {
  const {s} = mount('Feeds', async () => ({}));
  assert.equal(s.feedState({enabled:false}), 'feeds.disabled');
  assert.equal(s.feedState({enabled:true,stale:true,error:'bad'}), 'feeds.failed');
  assert.equal(s.feedState({enabled:true,stale:true}), 'feeds.stale');
  assert.equal(s.feedState({enabled:true,stale:false}), 'feeds.unknown');
  assert.equal(s.feedState({enabled:true,stale:false,last_success:1,expires_at:2}), 'feeds.expired');
  assert.equal(s.feedState({enabled:true,stale:false,last_success:1,expires_at:s.now/1000+100}), 'feeds.current');
  assert.equal(s.mode({enforce:true,enabled:false}), 'feeds.disabled');
  assert.equal(s.mode({enforce:false,enabled:true}), 'feeds.dryRun');
});
test('feeds ignore superseded and destroyed reads, including rejected requests', async () => {
  const pending = [];
  const {s, component} = mount('Feeds', () => new Promise((resolve,reject) => pending.push({resolve,reject})));
  const old = s.load(); const latest = s.load();
  pending[1].resolve({feeds:[{id:'new'}],runtime:{}}); await latest;
  pending[0].resolve({feeds:[{id:'old'}]}); await old;
  assert.equal(s.feeds[0].id, 'new');
  const late = s.load(); component.beforeDestroy.call(s);
  pending[2].reject(Error('late')); await late;
  assert.equal(s.error, ''); assert.equal(s.feeds[0].id, 'new');
});
test('destroyed feed mutation does not reload or reset editor', async () => {
  let done; const calls = [];
  const {s, component} = mount('Feeds', (a) => { calls.push(a); return new Promise(r=>done=r); });
  Object.assign(s.form,{id:'test',url:'https://example.org/list'});
  const p = s.save(); component.beforeDestroy.call(s); done({}); await p;
  assert.deepEqual(calls,['configure-feed']);
});
test('diagnosis queries exact server IP, shows all owners and never substitutes list filtering', async () => {
  const calls = [];
  const {s, template} = mount('Diagnosis', async (action,data) => { calls.push({action,data}); return {address:data.address,claims:[{id:'one',source:'feed-a',kind:'feed',value:'8.8.8.0/24',effective:false,suppressed:false},{id:'two',source:'local'}],enforcement:{state:'unknown'},counters:[],warnings:[]}; });
  s.address = ' 8.8.8.8 '; await s.inspect();
  assert.equal(JSON.stringify(calls), JSON.stringify([{action:'inspect-address',data:{address:'8.8.8.8'}}]));
  assert.equal(s.result.claims.length, 2);
  assert.equal(s.enforcementState, 'feeds.unknown');
  assert.match(template, /claim.value/); assert.match(template, /claim.expires_at/); assert.match(template, /claim.effective/);
  assert.doesNotMatch(template, /v-html|JSON.stringify|result.token/);
  assert.equal(s.claimState(undefined), 'feeds.unknown');
  assert.equal(s.claimState(false), 'diagnosis.no');
});
test('diagnosis suppression is feed-only source-specific bounded and re-inspects', async () => {
  const calls=[];
  const {s} = mount('Diagnosis', async (action,data) => {calls.push({action,data}); return {address:'8.8.8.8',claims:[]};});
  s.address='8.8.8.8'; await s.inspect();
  s.duration=3600;
  await s.suppress({id:'claim-not-feed-id',source:'feed-a',kind:'feed',suppressed:false});
  assert.equal(JSON.stringify(calls[1]), JSON.stringify({action:'suppress-feed',data:{id:'feed-a',address:'8.8.8.8',duration:3600}}));
  assert.equal(calls[2].action, 'inspect-address');
  for (const duration of [0,86401,'bad',1.5]) {s.duration=duration; await s.suppress({source:'feed-a',kind:'feed'});}
  s.duration=3600; await s.suppress({source:'local',kind:'local'});
  assert.equal(calls.length,3);
});
test('diagnosis ignores stale request and changed input, clears old causes on failures and navigation', async () => {
  const pending=[];
  const {s,component} = mount('Diagnosis', () => new Promise((resolve,reject)=>pending.push({resolve,reject})));
  s.address='8.8.8.8'; const first=s.inspect();
  s.address='1.1.1.1'; const second=s.inspect();
  pending[1].resolve({address:'1.1.1.1',claims:[]}); await second;
  pending[0].resolve({address:'8.8.8.8',claims:[]}); await first;
  assert.equal(s.result.address,'1.1.1.1');
  const failed=s.inspect(); pending[2].reject(Error('secret')); await failed;
  assert.equal(s.result,null); assert.equal(s.error,'feeds.requestFailed');
  const late=s.inspect(); component.beforeDestroy.call(s); pending[3].resolve({address:'1.1.1.1',claims:[]}); await late;
  assert.equal(s.result,null);
});
test('new routes, shared menu, local-unban guidance and EN/DE rendering keys are complete', () => {
  const router=fs.readFileSync(path.join(root,'src/router/index.js'),'utf8');
  const menu=fs.readFileSync(path.join(root,'src/components/AppSideMenuContent.vue'),'utf8');
  const locales=['en','de'].map(l=>JSON.parse(fs.readFileSync(path.join(root,'public/i18n',l,'translation.json'))));
  for(const [page,name] of [['feeds','Feeds'],['diagnosis','Diagnosis']]) {
    assert.ok(router.includes('path: "/'+page+'"'));
    assert.match(router,new RegExp('component: '+name));
    assert.ok(menu.includes("openPage('"+page+"')"));
    const {template}=mount(name,async()=>({}));
    for(const button of template.matchAll(/<NsButton\b[^>]*>/g)) assert.match(button[0],/type="button"/);
    for(const key of template.matchAll(/\$t\(['"]([\w.]+)['"]/g)) for(const locale of locales) assert.equal(typeof key[1].split('.').reduce((o,k)=>o?.[k],locale),'string',key[1]);
  }
  assert.match(fs.readFileSync(path.join(root,'src/views/Bans.vue'),'utf8'), /diagnosis.unbanHelp/);
  assert.match(locales[0].diagnosis.unbanHelp,/local.*feed/i);
});
test('enforcement cannot be healthy with expired, future, malformed or missing readback time', () => {
  for(const name of ['Feeds','Diagnosis']) {
    const {s}=mount(name,async()=>({}));
    function state(e) { if(name==='Feeds') return s.runtimeState(e); s.result={enforcement:e}; return s.enforcementState; }
    for(const checked_at of [undefined,1,'bad',s.now/1000+3600]) assert.equal(state({state:'applied',checked_at}), 'feeds.unknown');
    assert.equal(state({state:'applied',checked_at:s.now/1000}), name === 'Feeds' ? 'feeds.applied' : 'feeds.unknown');
    for(const status of ['stale','error','pending','disabled','unknown',undefined]) assert.equal(state({state:status,checked_at:s.now/1000}), 'feeds.unknown');
  }
});
test('diagnosis separates observed bouncer membership from applied feed policy', () => {
  const {s,template}=mount('Diagnosis',async()=>({}));
  const checked_at=s.now/1000;
  for(const [state,key] of [['present','diagnosis.present'],['not_observed','diagnosis.notObserved'],['applied','feeds.unknown'],['unknown','feeds.unknown']]) {
    s.result={enforcement:{state,checked_at},feed_enforcement:{state:'applied',checked_at}};
    assert.equal(s.enforcementState,key);
    assert.equal(s.feedEnforcementState,'feeds.applied');
  }
  s.result={enforcement:{state:'present',checked_at:1},feed_enforcement:{state:'applied',checked_at:1}};
  assert.equal(s.enforcementState,'feeds.unknown');
  assert.equal(s.feedEnforcementState,'feeds.unknown');
  assert.match(template,/diagnosis.bouncer/);
  assert.match(template,/feedEnforcementState/);
});
test('diagnosis input invalidation releases busy and obsolete suppression cannot end a newer inspection', async () => {
  const pending=[];
  const {s}=mount('Diagnosis',()=>new Promise(resolve=>pending.push(resolve)));
  s.address='8.8.8.8'; const first=s.inspect();
  s.address='1.1.1.1'; s.clearResult();
  assert.equal(s.busy,false);
  pending.shift()({address:'8.8.8.8',claims:[]}); await first;
  assert.equal(s.result,null);
  s.result={address:'1.1.1.1',claims:[]}; s.resultInput='1.1.1.1';
  const suppression=s.suppress({kind:'feed',source:'test'});
  s.clearResult(); const next=s.inspect();
  pending.shift()({}); await suppression;
  assert.equal(s.busy,true);
  pending.shift()({address:'1.1.1.1',claims:[]}); await next;
  assert.equal(s.busy,false);
});
test('failed feed readback clears previously healthy metadata', async () => {
  let fail=false;
  const {s}=mount('Feeds',async()=>{if(fail) throw Error('private'); return {feeds:[{id:'test'}],runtime:{state:'applied',checked_at:s.now/1000}};});
  await s.load(); fail=true; await s.load();
  assert.equal(s.runtimeState(s.runtime),'feeds.unknown');
  assert.equal(s.feeds.length,0);
});
test('diagnosis suppresses the canonical server address for equivalent expanded IPv6 input', async () => {
  const calls=[];
  const {s}=mount('Diagnosis',async(action,data)=>{calls.push({action,data}); return {address:'2606:4700:4700::1111',claims:[]};});
  s.address='2606:4700:4700:0:0:0:0:1111'; await s.inspect();
  await s.suppress({kind:'feed',source:'test'});
  assert.equal(calls[1]?.action,'suppress-feed');
  assert.equal(calls[1]?.data.address,'2606:4700:4700::1111');
});
module.exports = { mount };
