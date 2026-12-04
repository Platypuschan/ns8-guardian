// Production views/bridge/Carbon in loopback simulated NS8 shell; no real backend.
const { chromium } = require(process.env.PLAYWRIGHT_PATH || 'playwright');
const assert = require('node:assert/strict');
const fs = require('node:fs');
(async()=> {
 const browser=await chromium.launch({headless:true,args:['--no-sandbox']});
 const results=[];
 try {
  for(const locale of ['en','de']) {
   const context=await browser.newContext({locale,viewport:{width:1440,height:1100}});
   const page=await context.newPage(); const errors=[];
   page.on('pageerror',e=>errors.push(String(e)));
   await page.clock.install();
   const labels=JSON.parse(fs.readFileSync('public/i18n/'+locale+'/translation.json'));
   const malicious='<img src=x onerror="window.__xssCanary=1">DISPLAY_CANARY';
   const secret='RAW_FAILURE_CANARY https://user:password@example.invalid';
   let failLoad=false, failUnban=false;
   await page.route('**/api/module/*/tasks',async route=> {
    const body=route.request().postDataJSON();
    if((failLoad && body.action==='list-decisions') || (failUnban && body.action==='unban')) {
     await route.fulfill({status:200,contentType:'application/json',body:'{}'});
     await page.evaluate(({body,secret})=>window.core.$root.$emit(body.action+'-aborted-'+body.extra.eventId,{}, {error:secret}),{body,secret});
    } else await route.continue();
   });
   await page.route('**/api/queue',async route=> {
    const response=await route.fetch(); const queue=await response.json();
    for(const t of queue) {
     const now=await page.evaluate(()=>Date.now()/1000);
     if(t.action==='list-feeds') t.output={feeds:[{id:'review',enabled:true,enforce:true,stale:false,count:1,last_success:now,expires_at:now+2}],runtime:{state:'applied',checked_at:now}};
     if(t.action==='inspect-address') t.output={address:'8.8.8.8',claims:[{source:malicious,origin:malicious,scenario:malicious,kind:'local',scope:'Ip',value:'8.8.8.8',effective:true,suppressed:false}],enforcement:{state:'present',checked_at:now},feed_enforcement:{state:'applied',checked_at:now}};
     if(t.action==='list-decisions') t.output={decisions:[{id:1,ip:'8.8.8.8',scenario:malicious,machine:malicious}]};
    }
    await route.fulfill({response,json:queue});
   });
   await page.goto(process.env.FIXTURE_URL+'/cluster-admin/index.html#/apps/guardian1?page=feeds');
   const frame=page.frameLocator('#app-frame');
   await frame.getByRole('cell',{name:labels.feeds.current,exact:true}).waitFor();
   await page.clock.fastForward(3000);
   await frame.getByRole('cell',{name:labels.feeds.expired,exact:true}).waitFor();
   await frame.getByText(labels.diagnosis.title,{exact:true}).first().click();
   await frame.getByLabel(labels.diagnosis.address,{exact:true}).fill('8.8.8.8');
   await frame.getByRole('button',{name:labels.diagnosis.inspect,exact:true}).click();
   await frame.getByText(labels.diagnosis.present,{exact:false}).waitFor();
   assert.ok((await frame.locator('body').innerText()).includes(malicious));
   assert.equal(await frame.locator('img[onerror],script').filter({hasText:'DISPLAY_CANARY'}).count(),0);
   assert.equal(await frame.locator('[onerror]').count(),0);
   assert.equal(await page.frames()[1].evaluate(()=>window.__xssCanary),undefined);
   await page.clock.fastForward(301001);
   assert.equal(await frame.getByText(labels.diagnosis.present,{exact:false}).count(),0);
   assert.equal(await frame.getByText(labels.feeds.applied,{exact:false}).count(),0);
   await frame.getByText(labels.bans.title,{exact:true}).first().click();
   await frame.getByRole('cell',{name:malicious,exact:true}).first().waitFor();
   assert.equal(await frame.locator('[onerror]').count(),0);
   failLoad=true;
   await frame.getByRole('button',{name:labels.c.refresh,exact:true}).click();
   await frame.locator('.ns-inline-notification, .bx--inline-notification').filter({hasText:labels.c.error}).first().waitFor();
   assert.ok(!(await frame.locator('body').innerText()).includes(secret));
   failLoad=false; await frame.getByRole('button',{name:labels.c.refresh,exact:true}).click();
   await frame.getByRole('button',{name:labels.c.selectAll,exact:true}).click();
   failUnban=true;
   await frame.getByRole('button',{name:new RegExp(labels.c.unban)}).click();
   await frame.locator('.ns-inline-notification, .bx--inline-notification').filter({hasText:labels.c.error}).first().waitFor();
   assert.ok(!(await frame.locator('body').innerText()).includes(secret));
   assert.equal(await page.frames()[1].evaluate(()=>window.__xssCanary),undefined);
   assert.deepEqual(errors,[]);
   await page.screenshot({path:process.env.EVIDENCE_DIR+'/review-'+locale+'.png',fullPage:true});
   results.push({locale,passed:'real rendered expiry, idle >300s present/applied invalidation, escaped malicious Diagnosis/Bans strings, localized load/unban failures without raw canary'});
   await page.unrouteAll({behavior:'wait'});
   await context.close();
  }
  console.log(JSON.stringify({ok:true,fixture:true,results},null,2));
 } finally {await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
