/* Round six: original public data, two local frontends, no remote connections. */
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { performance } = require('node:perf_hooks');
const { chromium } = require(process.env.TRANSFER_PLAYWRIGHT_PACKAGE);
const required = (name) => { assert(process.env[name], name + ' is required'); return process.env[name]; };
const base = new URL(required('ROUND6_REPLAY_URL'));
const previousBase = new URL(required('ROUND6_BASELINE_URL'));
for (const value of [base, previousBase]) assert.equal(value.hostname, '127.0.0.1');
const site = required('ROUND6_REPLAY_SITE'), output = required('ROUND6_OUTPUT');
assert(!fs.existsSync(output), 'Do not replace previous browser evidence');
fs.mkdirSync(output);
const allowed = new Set([base.origin, previousBase.origin]);
const catalog = JSON.parse(fs.readFileSync(path.join(site, 'data/index.json'), 'utf8'));
assert.equal(catalog.scenarios.length, 3, 'Use the three original public real runs');
const scenarios = catalog.scenarios.map((entry, index) => ({ entry,
  name: ['normal', 'malicious', 'blackhole'][index],
  snapshot: JSON.parse(fs.readFileSync(path.join(site, 'data', entry.id, 'snapshot.json'), 'utf8')) }));
const sha = (data) => crypto.createHash('sha256').update(data).digest('hex');
const result = { schema: 'transfer-session-round6-browser-v1', started_utc: new Date().toISOString(), exit_code: 20,
  original_public_data_reexported: false, assertions: [], baseline: [], accuracy: [], startup: [], layout: [],
  fallbacks: [], performance: [], screenshots: [], recordings: [], page_errors: [], console_errors: [],
  warnings: [], external_requests: [], non_get_requests: [], failed_requests: [] };
const contexts = new Set();
let browser, currentPage, step = 'startup';
const laneShape = (items) => items.map(({id,state,completed,rejected,failed,pending,requeue,total}) => ({id,state,completed,rejected,failed,pending,requeue,total})).sort((a,b)=>a.id.localeCompare(b.id));
const agentShape = (items) => items.map(({id,state,security_trust,operational_reliability}) => ({id,state,security_trust,operational_reliability})).sort((a,b)=>a.id.localeCompare(b.id));
const distribution = (values) => { const sorted = values.slice().sort((a,b)=>a-b), rank=(p)=>sorted[Math.max(0,Math.ceil(sorted.length*p)-1)]??null;
  return { samples: sorted.length, p95_ms: rank(.95), p99_ms: rank(.99), max_ms: sorted.at(-1)??null }; };
async function until(page, condition, label, timeout=30000) {
  const end=performance.now()+timeout;
  while(performance.now()<end) { if(await page.evaluate(condition))return; await page.waitForTimeout(25); }
  throw new Error(label+' timed out at '+step);
}
const metrics=(page)=>page.evaluate(()=>window.transferSessionFlowMetrics());
const framePair=(page)=>page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve))));
async function open(options={}) {
  const context=await browser.newContext({viewport:options.viewport||{width:1440,height:900}, locale:'en-US', timezoneId:'UTC',
    colorScheme:options.theme||'light',reducedMotion:options.reduced?'reduce':'no-preference',serviceWorkers:'block',
    ...(options.video?{recordVideo:{dir:path.join(output,'videos'),size:{width:1440,height:900}}}:{})});
  contexts.add(context);
  await context.route('**/*',route=>{
    const request=route.request(), url=new URL(request.url());
    if(!allowed.has(url.origin)){result.external_requests.push(url.origin+url.pathname);return route.abort();}
    if(request.method()!=='GET')result.non_get_requests.push({method:request.method(),path:url.pathname});
    return route.continue();
  });
  if(options.noWebGL)await context.addInitScript(()=>{
    const original=HTMLCanvasElement.prototype.getContext;
    HTMLCanvasElement.prototype.getContext=function(kind,...args){return /^(webgl2?|experimental-webgl)$/.test(kind)?null:original.call(this,kind,...args);};
  });
  if(options.slowFrames)await context.addInitScript(()=>{
    const native=requestAnimationFrame.bind(window), cancel=cancelAnimationFrame.bind(window), pending=new Map();let next=1;
    window.requestAnimationFrame=(callback)=>{const id=next++, item={timer:0,frame:0};pending.set(id,item);
      item.timer=setTimeout(()=>{item.frame=native(()=>{pending.delete(id);callback(performance.now());});},75);return id;};
    window.cancelAnimationFrame=(id)=>{const item=pending.get(id);if(item){clearTimeout(item.timer);if(item.frame)cancel(item.frame);pending.delete(id);}};
  });
  const page=await context.newPage();currentPage=page;
  page.on('pageerror',error=>result.page_errors.push({step,message:error.message}));
  page.on('console',message=>{if(message.type()==='error')result.console_errors.push({step,text:message.text()});
    else if(message.type()==='warning')result.warnings.push({step,text:message.text()});});
  page.on('requestfailed',request=>result.failed_requests.push({step,path:new URL(request.url()).pathname,error:request.failure()?.errorText}));
  const cdp=await context.newCDPSession(page);await cdp.send('Network.enable');await cdp.send('Network.setCacheDisabled',{cacheDisabled:true});
  return {page,context,close:async()=>{await context.close();contexts.delete(context);}};
}
async function load(page,scenario,origin=base,measure=false){
  const started=performance.now(), response=await page.goto(new URL('/replay.html?scenario='+scenario.entry.id,origin).href,{waitUntil:'domcontentloaded'});
  assert.equal(response.status(),200);const headers=await response.allHeaders(),csp=headers['content-security-policy'];
  for(const policy of ["default-src 'self'","script-src 'self'","style-src 'self'","connect-src 'self'","object-src 'none'"])assert(csp.includes(policy));
  assert(!csp.includes('unsafe-'));assert.equal(headers['x-content-type-options'],'nosniff');assert.equal(headers['referrer-policy'],'no-referrer');
  await until(page,()=>window.transferPublicReplayMetrics?.().ready===true,'public chain verification');
  await until(page,()=>window.transferSessionFlowMetrics?.().lanes.length===3 && !document.getElementById('topology-play').disabled,'three rendered lanes and operable replay control');
  await framePair(page);
  const elapsed=performance.now()-started;
  assert.equal(await page.locator('html').getAttribute('lang'),'en');
  assert.equal(await page.locator('#session-id').innerText(),scenario.entry.title);
  assert.equal(await page.locator('#integrity-toggle').innerText(),'Derived chain verified in browser · MAC verified at export time');
  assert.equal(await page.locator('#login-view,#logout-button,input[type=password]').count(),0);
  const proof=await page.evaluate(()=>window.transferPublicReplayMetrics());assert.equal(proof.signature,'verified');assert.equal(proof.at_export,'verified_at_export');
  if(measure){result.startup.push({scenario:scenario.name,cold_cache:true,navigation_to_verified_interactive_ms:elapsed,
    boundary:'Fresh incognito context; browser launch excluded; starts immediately before navigation; original derived chain verified, three lanes rendered and replay control enabled, followed by two paint frames.'});
    assert(elapsed<=2000,'Cold cache navigation exceeded 2000ms: '+elapsed);}
  return elapsed;
}
async function seek(page,value){await page.locator('#topology-time').evaluate((node,v)=>{node.value=String(v);node.dispatchEvent(new Event('input',{bubbles:true}));},value);await framePair(page);}
async function end(page){await seek(page,1000);await until(page,()=>window.transferSessionFlowMetrics().authoritative_at_end,'authoritative end');}
async function assertEnd(page,scenario,label,baseline){
  await end(page);const flow=await metrics(page);
  assert.deepEqual(laneShape(flow.lanes),laneShape(scenario.snapshot.lanes),label+' lane/source parity');
  assert.deepEqual(agentShape(flow.agents),agentShape(scenario.snapshot.agents),label+' agent/source parity');
  if(baseline){assert.deepEqual(laneShape(flow.lanes),laneShape(baseline.lanes),label+' old/new lanes');assert.deepEqual(agentShape(flow.agents),agentShape(baseline.agents),label+' old/new agents');
    const edges=(items)=>items.map(({key,agent_id,lane_id,total,completed,rejected,failed,timeout,stale,unrouted})=>({key,agent_id,lane_id,total,completed,rejected,failed,timeout,stale,unrouted})).sort((a,b)=>a.key.localeCompare(b.key));
    assert.deepEqual(edges(flow.edges),edges(baseline.edges),label+' old/new edge counters');}
  for(const lane of scenario.snapshot.lanes){const row=page.locator(`#lane-list tr[data-lane-id="${lane.id}"]`);
    for(const key of ['state','completed','rejected','failed','pending','requeue','total'])assert.equal(await row.getAttribute('data-'+key),String(lane[key]));}
  result.accuracy.push({scenario:scenario.name,label,lanes:flow.lanes,agents:flow.agents,edges:flow.edges});return flow;
}
async function labelBounds(page,label){
  const observed=await page.evaluate(()=>{
    const rect=(element)=>{const r=element.getBoundingClientRect();return{left:r.left,right:r.right,top:r.top,bottom:r.bottom,width:r.width,height:r.height};};
    const labels=[...document.querySelectorAll('.flow-node-label')].map(node=>({id:node.dataset.agentId||node.dataset.laneId||'sender',text:node.textContent,...rect(node)}));
    const intersects=[];for(let a=0;a<labels.length;a++)for(let b=a+1;b<labels.length;b++)if(Math.min(labels[a].right,labels[b].right)-Math.max(labels[a].left,labels[b].left)>.5&&Math.min(labels[a].bottom,labels[b].bottom)-Math.max(labels[a].top,labels[b].top)>.5)intersects.push([labels[a].id,labels[b].id]);
    const stage=rect(document.querySelector('#topology-stage'));
    const nodes=window.transferSessionFlowMetrics().layout.nodes.map(node=>({id:node.id,left:stage.left+node.screen_x-node.screen_radius,right:stage.left+node.screen_x+node.screen_radius,top:stage.top+node.screen_y-node.screen_radius,bottom:stage.top+node.screen_y+node.screen_radius}));
    const node_intersections=[];for(const label of labels)for(const node of nodes)if(Math.min(label.right,node.right)-Math.max(label.left,node.left)>.5&&Math.min(label.bottom,node.bottom)-Math.max(label.top,node.top)>.5)node_intersections.push([label.id,node.id]);
    return {labels,intersects,nodes,node_intersections,stage,viewport:document.documentElement.clientWidth,scroll_width:document.documentElement.scrollWidth,body_width:document.body.scrollWidth,layout:window.transferSessionFlowMetrics().layout};
  });
  assert.equal(observed.labels.length,8,label+' all nodes need labels');assert.deepEqual(observed.intersects,[],label+' label overlap');assert.deepEqual(observed.node_intersections,[],label+' label/node overlap');
  assert(observed.labels.every(r=>r.width>0&&r.height>0&&r.left>=observed.stage.left-1&&r.right<=observed.stage.right+1&&r.top>=observed.stage.top-1&&r.bottom<=observed.stage.bottom+1),label+' labels outside flow');
  assert(observed.scroll_width<=observed.viewport+1&&observed.body_width<=observed.viewport+1,label+' page overflow');
  result.layout.push({label,...observed});
}
async function capture(page,name,fullPage=true){
  await page.mouse.move(3,3);await page.evaluate(()=>scrollTo(0,0));await page.waitForTimeout(280);await framePair(page);
  const filename=path.join(output,name);await page.screenshot({path:filename,fullPage,animations:'disabled'});const bytes=fs.readFileSync(filename);
  result.screenshots.push({file:name,sha256:sha(bytes),bytes:bytes.length,viewport:page.viewportSize()});
}
async function units(page){
  const failed=await page.locator('#summary-strip [data-key="failed"]').innerText();assert(/failed chunks?\b|Failed chunks: not recorded/.test(failed),'terminal summary chunk units');
  const labels=await page.locator('.flow-edge-note').evaluateAll(nodes=>nodes.map(node=>({text:node.textContent,title:node.title})));
  for(const item of labels){const value=item.text+' '+item.title;
    if(/\bfailed\b/.test(value))assert(/\d[\d,]* failed uploads?\b/.test(value),'failed upload edge unit: '+value);
    if(/\brejected\b/.test(value))assert(/\d[\d,]* rejected chunks?\b/.test(value),'rejected chunk edge unit: '+value);
    if(/\bcompleted\b/.test(value))assert(/\d[\d,]* completed chunks?\b/.test(value),'completed chunk edge unit: '+value);
    if(/\btimeout/.test(value))assert(/\d[\d,]* upload timeouts?\b/.test(value),'upload timeout edge unit: '+value);
  }
  result.assertions.push({name:'explicit chunk and upload units',failed_summary:failed,edge_labels:labels});
}
async function ensurePlayback(page,speed='1'){
  await seek(page,0);await page.selectOption('#topology-speed',speed);assert(await page.locator('#topology-play').isEnabled(),'play available in every renderer');
  if(!(await metrics(page)).playing)await page.locator('#topology-play').click();
}
async function recordMotion(page,label,reduced){
  await ensurePlayback(page);const before=await metrics(page);
  if(!reduced)await until(page,()=>window.transferSessionFlowMetrics().symbols_shown>0,label+' real data block',10000);
  const first=await metrics(page);await page.waitForTimeout(120);const second=await metrics(page);
  assert(second.cursor>before.cursor,label+' cursor advances');
  if(reduced){assert.equal(second.symbols_shown,0);assert.equal(second.data_animation_active,false);assert.equal(await page.locator('.flow-block-symbol').count(),0);}
  else{assert(first.symbols_shown<=200&&second.symbols_shown<=200);assert.equal(first.data_animation_active,true);
    const moved=first.symbol_positions.some(a=>second.symbol_positions.some(b=>a.sequence===b.sequence&&a.kind===b.kind&&(Math.abs(a.x-b.x)>.05||Math.abs(a.y-b.y)>.05||Math.abs(a.opacity-b.opacity)>.001)));
    assert(moved,label+' actual rendered block positions/opacity change');}
  result.fallbacks.push({label,before,first,second,recorded_positions_tested:!reduced});
}
async function measurePerformance(scenario){
  step='independent desktop frame distribution';const opened=await open(),page=opened.page;await load(page,scenario);await end(page);
  await page.evaluate(()=>{window.__round6Frames=[];window.__round6Recording=false;});
  await seek(page,0);await page.selectOption('#topology-speed','16');
  await page.evaluate(()=>{window.__round6Recording=true;const tick=(time)=>{if(!window.__round6Recording)return;window.__round6Frames.push(time);requestAnimationFrame(tick);};requestAnimationFrame(tick);});
  await page.locator('#topology-play').click();await until(page,()=>document.getElementById('topology-play').getAttribute('aria-pressed')==='false' && document.getElementById('topology-time').value==='1000','16x complete',60000);
  const playback=await page.evaluate(()=>{window.__round6Recording=false;return window.__round6Frames.slice();});
  const gaps=playback.slice(1).map((value,index)=>value-playback[index]);const replayStats=distribution(gaps);
  result.performance.push({label:'16x replay',scenario:scenario.name,frame_times:replayStats,all_timestamps_ms:playback,flow:await metrics(page),no_parallel_recording:true,no_slow_frames_removed:true,completion_poll:'button-and-cursor DOM state only; full geometry metrics collected after measurement'});
  assert(replayStats.samples>=20&&replayStats.p95_ms<=20&&replayStats.p99_ms<=34,'16x p95/p99 frame budget: '+JSON.stringify(replayStats));
  const switches=await page.evaluate(async()=>{const frames=[],views=[];let recording=true;const tick=time=>{if(recording){frames.push(time);requestAnimationFrame(tick);}};requestAnimationFrame(tick);
    for(let cycle=0;cycle<16;cycle++)for(const view of ['timeline','agents','inspector','overview']){const started=performance.now();document.querySelector(`[data-view="${view}"]`).click();await new Promise(requestAnimationFrame);await new Promise(requestAnimationFrame);views.push({view,elapsed_ms:performance.now()-started});}
    recording=false;return{frames,views};});
  const stats=distribution(switches.frames.slice(1).map((time,index)=>time-switches.frames[index]));
  result.performance.push({label:'view switches',frame_times:stats,...switches,no_idle_padding:true});
  assert(stats.samples>=120&&stats.p95_ms<=20&&stats.p99_ms<=34,'view switching p95/p99 budget: '+JSON.stringify(stats));
  await opened.close();
}
async function main(){
  browser=await chromium.launch({channel:'chromium',headless:true,args:['--enable-precise-memory-info']});result.browser=browser.version();
  const baseline=new Map();
  for(const scenario of scenarios){step='old frontend '+scenario.name;const opened=await open();await load(opened.page,scenario,previousBase);
    const flow=await assertEnd(opened.page,scenario,'baseline');baseline.set(scenario.name,flow);result.baseline.push({scenario:scenario.name,flow});await opened.close();}
  for(const scenario of scenarios){
    step='new desktop '+scenario.name;const opened=await open(),page=opened.page;await load(page,scenario,base,true);await assertEnd(page,scenario,'new desktop',baseline.get(scenario.name));
    let flow=await metrics(page);assert.equal(flow.renderer,'3d');assert.equal(flow.three_revision,'186');assert.equal(flow.rotation_enabled,true);
    await units(page);
    if(scenario.name==='blackhole'){
      await page.waitForTimeout(280);const painted=await metrics(page),node=painted.rendered_nodes.find(item=>item.kind==='receiver'&&item.id==='r3');
      assert.equal(node.color.toLowerCase(),painted.semantic_colors.failed.toLowerCase(),'unreachable Receiver actually renders amber');
      assert.equal(painted.symbol_colors.failed.toLowerCase(),painted.semantic_colors.timeout.toLowerCase(),'failed upload blocks actually render gray');
    }
    for(const height of [600,800,1080]){await page.setViewportSize({width:1440,height});await framePair(page);await labelBounds(page,scenario.name+'-1440x'+height);}
    await page.setViewportSize({width:1440,height:900});await page.selectOption('#theme-choice','light');await capture(page,scenario.name+'-desktop-light.png');
    await page.selectOption('#theme-choice','dark');await capture(page,scenario.name+'-desktop-dark.png');
    await page.setViewportSize({width:1920,height:1080});await page.selectOption('#theme-choice','light');await page.locator('#presentation-button').click();await framePair(page);
    await labelBounds(page,scenario.name+'-presentation');await capture(page,scenario.name+'-presentation-1920x1080.png',false);await page.locator('#presentation-button').click();
    // Manual orbit changes only the viewpoint; it never rotates by itself.
    const before=await metrics(page),box=await page.locator('#topology-stage').boundingBox();await page.mouse.move(box.x+box.width*.48,box.y+box.height*.12);await page.mouse.down();await page.mouse.move(box.x+box.width*.48+55,box.y+box.height*.12+25,{steps:5});await page.mouse.up();await framePair(page);
    const rotated=await metrics(page);assert(rotated.rotation_x!==before.rotation_x||rotated.rotation_y!==before.rotation_y,'manual orbit');
    await page.waitForTimeout(260);flow=await metrics(page);assert.equal(flow.rotation_x,rotated.rotation_x);assert.equal(flow.rotation_y,rotated.rotation_y);
    await page.locator('#topology-reset').click();await framePair(page);const reset=await metrics(page);assert.equal(reset.rotation_x,before.rotation_x);assert.equal(reset.rotation_y,before.rotation_y);
    await opened.close();
    step='mobile '+scenario.name;const mobile=await open({viewport:{width:390,height:844}});await load(mobile.page,scenario);await assertEnd(mobile.page,scenario,'new mobile',baseline.get(scenario.name));
    assert.equal((await metrics(mobile.page)).renderer,'2d');await labelBounds(mobile.page,scenario.name+'-390px');await capture(mobile.page,scenario.name+'-mobile-390.png');await mobile.close();
  }
  const malicious=scenarios.find(item=>item.name==='malicious');
  for(const mode of ['noWebGL','reduced']){step='fallback '+mode;const opened=await open({[mode]:true}),page=opened.page;await load(page,malicious);
    assert.equal((await metrics(page)).renderer,'2d');if(mode==='noWebGL')assert((await metrics(page)).fallback_reason,'visible fallback reason');
    await recordMotion(page,mode,mode==='reduced');await assertEnd(page,malicious,mode,baseline.get('malicious'));await capture(page,mode+'-equivalent-2d.png');await opened.close();}
  step='sustained slow-frame automatic fallback';{
    const opened=await open({slowFrames:true}),page=opened.page;await load(page,malicious);await ensurePlayback(page);
    await until(page,()=>window.transferSessionFlowMetrics().renderer==='2d','slow-frame fallback',15000);const observed=await metrics(page);
    assert(observed.fallback_reason);assert(observed.fallback_samples>=24);result.fallbacks.push({label:'deterministically delayed rAF, not a performance acceptance run',observed});await opened.close();}
  // Performance is measured with all recording/screenshot contexts closed.
  await measurePerformance(scenarios.find(item=>item.name==='blackhole'));
  for(const scenario of scenarios){step='recording '+scenario.name;const opened=await open({video:true}),page=opened.page,started=performance.now();await load(page,scenario);
    await ensurePlayback(page,scenario.name==='blackhole'?'4':'1');
    if(scenario.name==='blackhole'){
      const final=scenario.snapshot.events.find(event=>event.type==='receiver_lane_final'&&event.lane_id==='r3'&&event.status==='failed');
      assert(final,'recorded r3 failure required for the failure clip');
      const span=Date.parse(scenario.snapshot.ended_at)-Date.parse(scenario.snapshot.started_at),start=Date.parse(scenario.snapshot.started_at);
      await seek(page,Math.max(0,Math.min(950,(Date.parse(final.timestamp)-24000-start)/span*1000)));
      await page.locator('#topology-play').click();
    }
    await page.waitForTimeout(11000);const recorded_end=await metrics(page);const video=page.video();await opened.close();
    const recorded=await video.path(),filename=scenario.name+'-flow-replay.webm';fs.renameSync(recorded,path.join(output,filename));const bytes=fs.readFileSync(path.join(output,filename));
    result.recordings.push({scenario:scenario.name,file:filename,bytes:bytes.length,sha256:sha(bytes),capture_wall_seconds:(performance.now()-started)/1000,final_lanes:recorded_end.lanes,content:'original recorded events only'});}
  assert.equal(result.screenshots.length,14);assert.equal(result.recordings.length,3);assert.equal(result.page_errors.length,0);assert.equal(result.console_errors.length,0);assert.equal(result.external_requests.length,0);assert.equal(result.non_get_requests.length,0);assert.equal(result.failed_requests.length,0);
  result.exit_code=0;
}
(async()=>{try{await main();}catch(error){result.failure={step,type:error.name,message:error.message,stack:error.stack};
  try{if(currentPage&&!currentPage.isClosed()){await currentPage.screenshot({path:path.join(output,'first-failure.png'),fullPage:true});result.failure.metrics=await metrics(currentPage);}}catch(capture){result.failure.capture_error=capture.message;}}
  finally{for(const context of contexts){try{await context.close();}catch{}}if(browser)await browser.close();result.finished_utc=new Date().toISOString();fs.writeFileSync(path.join(output,'result.json'),JSON.stringify(result,null,2)+'\n',{flag:'wx'});process.stdout.write(JSON.stringify({exit_code:result.exit_code,step,screenshots:result.screenshots.length,recordings:result.recordings.length,failure:result.failure?.message})+'\n');process.exitCode=result.exit_code;}})();
