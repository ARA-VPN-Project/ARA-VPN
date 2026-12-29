// Run from the repository root with node cmd/ara-control/testdata/backbone.cjs
// Test the production rendering functions with no network or stored data.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const vm=require('node:vm');

for(const lang of ['en','ru']){
  const summary={}, dialog={open:false,addEventListener(){}};
  const ctx=vm.createContext({
    LANG:lang,pi:(ru,en)=>lang==='en'?en:ru,esc:String,countryLabel:x=>x,
    document:{getElementById:id=>id==='pair-editor'?dialog:null,querySelector:()=>summary},
    accessState:{edge:'ingress'},exitProfiles:new Map(),linkEditors:new Map()
  });
  const read=file=>fs.readFileSync(path.join(__dirname,'..',file),'utf8');
  function load(file,start,end){
    const src=read(file),from=src.indexOf(start),to=src.indexOf(end,from);
    assert(from>=0&&to>from);
    vm.runInContext(src.slice(from,to),ctx);
  }
  load('transit_profiles.js','const transitNames=','function transitVariants(');
  load('transit_profiles.js','function linkOrder(','function liveTransitHTML(');
  load('access_center.js','let liveExitSummary;','async function refreshExits(');
  vm.runInContext(read('backbone.js'),ctx);
  const options=[{id:'p1',protocol:'trojan',transport:'tcp'},{id:'p2',protocol:'hysteria2',transport:'udp'}];
  const link={id:'link1',edge_id:'ingress',exit_id:'exit',profile_ids:['p1','p2']};
  ctx.linkEditors.set(link.id,{link,options});
  ctx.linkEditors.set('other',{link:{...link,id:'other',edge_id:'elsewhere',exit_id:'not-here'},options});
  ctx.linkEditors.set('old',{link:{...link,id:'old',revoked_at:'2025-01-01',exit_id:'revoked'},options});
  const base={link_id:link.id,preferred:'ipip',route:'direct',mode:'auto',
    peer_confirmed:true,transport_health:'healthy',paths:[
      {kind:'ipip',state:'healthy',rtt_ms:12.25},{kind:'gre',state:'healthy',rtt_ms:16.5}
    ]};
  ctx.updatePairStatus({pairs:[base]});
  const ping={id:link.exit_id,role:'foreign',state:'healthy',probe_ms:44};
  const shown=ctx.withConfiguredExits([ping]);
  assert.equal(shown.length,1);
  assert.equal(shown[0].pendingLinks.length,1);
  assert.equal(ping.pendingLinks,undefined);
  const card=ctx.exitCard(shown[0]);
  assert.equal(card.match(/WireGuard/g).length,2);
  assert.match(card,/Trojan/);
  assert.match(card,/Hysteria2/);
  assert.match(card,/12[,.]25/);
  assert.match(card,lang==='ru'?/Обычные каналы/:/Standard transports/);
  const delayed=ctx.withConfiguredExits([{...ping,id:'second'}]);
  assert.equal(delayed.length,2);
  assert.equal(delayed[1].state,'stale');
  ctx.delayed=delayed;
  vm.runInContext("liveExitSummary={nodes:delayed,at:Date.now()};applyLiveExitSummary()",ctx);
  assert.match(summary.textContent,lang==='ru'?/1 из 2/:/1 of 2/);
  const reported=ctx.withConfiguredExits([{...ping,transit:{link_id:link.id}}]);
  assert.equal(reported.length,1);
  assert.equal(reported[0].pendingLinks,undefined);
  ctx.updatePairStatus({pairs:[{...base,route:'gre',emergency:true}]});
  assert.match(ctx.pairCardContent(link.id),/✓ WireGuard · GRE/);
  ctx.updatePairStatus(null);
  const stale=ctx.pairCardContent(link.id);
  assert.doesNotMatch(stale,/12[,.]25|16[,.]5|✓/);
  assert.match(stale,lang==='ru'?/Нет свежих данных/:/Report expired/);
  console.log('PASS',lang,'standby state, exit count, missing probes and stale RTT');
}
