// Real production/dev UI, Ns/Carbon components and pinned core CSS in a simulated NS8 shell.
// This is NOT a live backend, downloader or firewall test.
const { chromium } = require(process.env.PLAYWRIGHT_PATH || 'playwright');
const assert = require('node:assert/strict');
const fs = require('node:fs');
(async () => {
  const browser = await chromium.launch({headless:true,args:['--no-sandbox']});
  const results=[];
  try {
    for (const locale of ['en','de']) {
      const context=await browser.newContext({locale,viewport:{width:1440,height:1100}});
      const page=await context.newPage();
      const errors=[]; const diagnostics=[];
      page.on('pageerror',e=>errors.push(String(e)));
      page.on('console',m=>{ if(['error','warning'].includes(m.type())) diagnostics.push(m.text().replace(/token=[^\s'"&]+/g,'token=[redacted]')); });
      const base=process.env.FIXTURE_URL || 'http://127.0.0.1:5193';
      await page.goto(base+'/cluster-admin/index.html#/apps/guardian1?page=feeds');
      const frame=page.frameLocator('#app-frame');
      const labels=JSON.parse(fs.readFileSync('public/i18n/'+locale+'/translation.json','utf8'));
      const t=labels.feeds; const d=labels.diagnosis;
      await frame.getByText(t.empty,{exact:true}).waitFor();
      assert.equal(await frame.getByLabel(t.enabled,{exact:true}).isChecked(),false);
      assert.equal(await frame.getByLabel(t.enforce,{exact:true}).isChecked(),false);
      await frame.getByLabel(t.id,{exact:true}).fill('browser-'+locale);
      await frame.getByLabel(t.url,{exact:true}).fill('https://example.org/list.txt');
      await frame.getByLabel(t.enabled,{exact:true}).check({force:true});
      await frame.getByRole('button',{name:t.save,exact:true}).click();
      let row=frame.getByRole('row').filter({hasText:'browser-'+locale});
      await row.getByText(t.dryRun,{exact:true}).waitFor();
      const state=()=>page.request.get(base+'/api/fixture-state').then(r=>r.json());
      let s=await state();
      assert.equal(s.feeds.find(f=>f.id==='browser-'+locale).enforce,false);
      assert.equal(s.calls.filter(c=>c.action==='configure-feed').at(-1).data.enabled,true);
      await row.getByRole('button',{name:t.edit,exact:true}).click();
      assert.equal(await frame.getByLabel(t.id,{exact:true}).isDisabled(),true);
      await frame.getByLabel(t.enforce,{exact:true}).check({force:true});
      await frame.getByRole('button',{name:t.save,exact:true}).click();
      await row.getByText(t.enforceRequested,{exact:true}).waitFor();
      s=await state(); assert.equal(s.feeds.find(f=>f.id==='browser-'+locale).enforce,true);
      await row.getByRole('button',{name:t.download,exact:true}).click();
      await row.getByText('100000',{exact:true}).waitFor();
      await row.getByText(t.current,{exact:true}).waitFor();
      assert.match(await frame.locator('body').innerText(),new RegExp(t.unknown.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')));
      // A 100k-entry feed remains one metadata row, not 100k local decisions.
      assert.equal(await frame.getByRole('row').count(),2);
      await row.scrollIntoViewIfNeeded();
      await page.screenshot({path:(process.env.EVIDENCE_DIR || '.')+'/feeds-populated-'+locale+'.png',fullPage:true});
      await frame.getByText(d.title,{exact:true}).first().click();
      await frame.getByLabel(d.address,{exact:true}).fill('8.8.8.8');
      await frame.getByRole('button',{name:d.inspect,exact:true}).click();
      await frame.getByRole('cell',{name:'Range: 8.8.8.0/24',exact:true}).waitFor();
      await frame.getByText(d.present,{exact:false}).waitFor();
      await frame.getByText(t.applied,{exact:false}).waitFor();
      await page.screenshot({path:(process.env.EVIDENCE_DIR || '.')+'/diagnosis-'+locale+'.png',fullPage:true});
      await frame.getByRole('cell',{name:'Range: 8.8.8.0/24',exact:true}).scrollIntoViewIfNeeded();
      await page.screenshot({path:(process.env.EVIDENCE_DIR || '.')+'/diagnosis-claims-'+locale+'.png',fullPage:true});
      assert.equal(await frame.getByRole('button',{name:d.suppress,exact:true}).count(),1);
      await frame.getByRole('button',{name:d.suppress,exact:true}).click();
      await frame.getByRole('button',{name:d.suppress,exact:true}).waitFor({state:'detached'});
      s=await state();
      const suppression=s.calls.filter(c=>c.action==='suppress-feed').at(-1);
      assert.deepEqual(suppression.data,{id:'browser-'+locale,address:'8.8.8.8',duration:3600});
      assert.equal(s.calls.some(c=>c.action==='unban'),false);
      await frame.getByText(t.title,{exact:true}).first().click();
      await row.getByRole('button',{name:labels.c.remove,exact:true}).waitFor();
      await row.getByRole('button',{name:labels.c.remove,exact:true}).click();
      const modal=frame.getByRole('dialog');
      await modal.locator('input').fill('browser-'+locale);
      await modal.getByRole('button',{name:labels.c.removeConfirm,exact:true}).click();
      await frame.getByText(t.empty,{exact:true}).waitFor();
      s=await state(); assert.equal(s.feeds.length,0);
      assert.equal(errors.length,0,errors.join('\n'));
      // Development Vue/i18n warnings must not be hidden by a production-only run.
      assert.equal(diagnostics.filter(x=>/\[Vue warn\]|\[vue-i18n\]/.test(x)).length,0,diagnostics.join('\n'));
      results.push({locale,checks:'off defaults, separate opt-in, create/edit/readback, bounded rows, refresh/expiry distinction, server CIDR diagnosis, source-only suppression, typed delete, no Vue/i18n errors',diagnostics});
      await page.screenshot({path:(process.env.EVIDENCE_DIR || '.')+'/feeds-'+locale+'.png',fullPage:true});
      await context.close();
    }
    console.log(JSON.stringify({ok:true,results},null,2));
  } finally { await browser.close(); }
})().catch(e=>{console.error(e);process.exitCode=1;});
