// Real Vue 2 reactivity/computed caching with a deterministic clock; no backend.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const Vue = require('vue');
function fixture() {
  let now = 1700000000000, next = 0;
  const timers = new Map(), callbacks = [];
  class Clock extends Date { static now() { return now; } }
  function mount(name, task = async () => ({})) {
    const source = fs.readFileSync(path.join(__dirname, '../src/views', name + '.vue'), 'utf8');
    const script = source.match(/<script>([\s\S]*?)<\/script>/)[1]
      .replace(/import (\w+) from "[^"]+";/g, 'const $1 = {};')
      .replace('export default', 'module.exports =');
    const context = { module: {exports:{}}, Date:Clock, Set, Number, URL,
      setInterval(fn, delay) { const id = ++next; timers.set(id, {fn, delay}); callbacks.push(fn); return id; },
      clearInterval(id) { timers.delete(id); } };
    vm.runInNewContext(script, context);
    const component = context.module.exports;
    return new Vue({ ...component, methods:{...component.methods, task}, mocks: {}, beforeCreate() { this.$t = key => key; } });
  }
  return { mount, timers, callbacks, elapse(ms) { now += ms; }, get now() { return now; }, async advance(ms) {
    now += ms;
    for (const {fn} of [...timers.values()]) fn();
    await new Promise(setImmediate); await Vue.nextTick();
  } };
}
test('Diagnosis real Vue cached present/applied status ages without another response', async () => {
  const f = fixture(); const s = f.mount('Diagnosis');
  s.result = { enforcement:{state:'present',checked_at:f.now/1000}, feed_enforcement:{state:'applied',checked_at:f.now/1000} };
  assert.equal(s.enforcementState, 'diagnosis.present');
  assert.equal(s.feedEnforcementState, 'feeds.applied');
  const seen=[]; s.$watch(() => s.enforcementState + '/' + s.feedEnforcementState, x => seen.push(x));
  try {
    await f.advance(300000);
    assert.equal(s.enforcementState, 'diagnosis.present');
    await f.advance(1001);
    assert.equal(s.enforcementState, 'feeds.unknown');
    assert.equal(s.feedEnforcementState, 'feeds.unknown');
    assert.deepEqual(seen, ['feeds.unknown/feeds.unknown']);
  } finally { s.$destroy(); }
});
test('Feeds real Vue render dependencies age runtime and row expiry without a reload', async () => {
  const f=fixture(); let requests=0;
  const s=f.mount('Feeds', async()=> { requests++; return {runtime:{state:'applied',checked_at:f.now/1000},feeds:[{id:'one',enabled:true,stale:false,last_success:f.now/1000,expires_at:(f.now+2000)/1000}]}; });
  await new Promise(setImmediate); await Vue.nextTick();
  const rendered=Vue.observable({text:''});
  s.$watch(() => s.runtimeState(s.runtime) + '/' + s.feeds.map(x=>s.feedState(x)).join(','), x=> {rendered.text=x;}, {immediate:true});
  try {
    assert.equal(rendered.text,'feeds.applied/feeds.current');
    await f.advance(2000);
    assert.equal(rendered.text,'feeds.applied/feeds.expired');
    await f.advance(300001);
    assert.equal(rendered.text,'feeds.unknown/feeds.expired');
    assert.equal(requests,1);
  } finally {s.$destroy();}
});
test('real Vue clocks remain single per view, bounded, and late callbacks cannot mutate destroyed views', async()=> {
  const f=fixture();
  for(const name of ['Diagnosis','Feeds','Diagnosis','Feeds']) {
    const s=f.mount(name); await new Promise(setImmediate); await Vue.nextTick();
    try {
      assert.equal(f.timers.size,1);
      assert.ok([...f.timers.values()].every(t=>t.delay>=1000 && t.delay<=10000));
      await f.advance(1000);
    } finally {s.$destroy();}
    assert.equal(f.timers.size,0);
    const snapshot=JSON.stringify(s.$data);
    await f.advance(1000); for(const callback of f.callbacks) callback();
    await new Promise(setImmediate); await Vue.nextTick();
    assert.equal(JSON.stringify(s.$data),snapshot);
  }
});
test('future and malformed readback stay unknown in actual Vue runtime', async()=> {
  const f=fixture();
  for(const name of ['Diagnosis','Feeds']) {
    const s=f.mount(name); await new Promise(setImmediate); await Vue.nextTick();
    try {
      for(const checked_at of [undefined,null,'not-a-date',Infinity,f.now/1000+3600]) {
        const e={state:'applied',checked_at};
        s.result={enforcement:{...e,state:'present'},feed_enforcement:e}; s.runtime=e;
        await f.advance(1000);
        if(name==='Diagnosis') {assert.equal(s.enforcementState,'feeds.unknown'); assert.equal(s.feedEnforcementState,'feeds.unknown');}
        else assert.equal(s.runtimeState(s.runtime),'feeds.unknown');
      }
    } finally {s.$destroy();}
  }
});
test('new responses between clock ticks are evaluated at receipt time', async()=> {
  const f=fixture();
  for(const name of ['Diagnosis','Feeds']) {
    const s=f.mount(name,async()=>({enforcement:{state:'present',checked_at:f.now/1000},runtime:{state:'applied',checked_at:f.now/1000}}));
    await new Promise(setImmediate);
    try {
      f.elapse(500);
      if(name==='Diagnosis') {s.address='8.8.8.8'; await s.inspect(); assert.equal(s.enforcementState,'diagnosis.present');}
      else {await s.load(); assert.equal(s.runtimeState(s.runtime),'feeds.applied');}
    } finally {s.$destroy();}
  }
});
test('Bans load and unban errors never expose raw failure canary', async()=> {
  const f=fixture(); const canary='RAW_SECRET_CANARY <img src=x onerror=alert(1)>';
  const s=f.mount('Bans',async()=>{throw Error(canary);});
  await new Promise(setImmediate); await Vue.nextTick();
  try {
    assert.equal(s.error,'c.error'); assert.ok(!s.error.includes(canary));
    s.error=''; s.selected=['8.8.8.8']; await s.unban();
    assert.equal(s.error,'c.error'); assert.ok(!s.error.includes(canary));
    const source=fs.readFileSync(path.join(__dirname,'../src/views/Bans.vue'),'utf8');
    assert.doesNotMatch(source,/e\.message|v-html/);
  } finally {s.$destroy();}
});
