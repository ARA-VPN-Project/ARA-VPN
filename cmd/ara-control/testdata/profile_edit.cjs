// Run from the repository root with node cmd/ara-control/testdata/profile_edit.cjs
// Exercise the real ordering and form serializers without a browser or server.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
class Element {
  constructor(tag){
    this.tag=tag;this.children=[];this.dataset={};this.handlers={};
    this.classList={add(){},toggle(){}};
  }
  append(...els){this.children.push(...els)}
  setAttribute(){}
  matches(selector){return selector==='[data-delivery]'&&this.dataset.delivery!==undefined}
  addEventListener(type,fn){this.handlers[type]=fn}
  dispatchEvent(event){this.handlers[event.type]?.(event)}
  all(){return [this,...this.children.flatMap(el=>el.all())]}
  querySelectorAll(selector){
    assert.equal(selector,'input[data-variant]');
    return this.all().filter(el=>el.dataset.variant);
  }
}
const ctx = vm.createContext({pi: (ru, en) => en, LOCAL_TROJAN:true,
  document:{createElement:tag=>new Element(tag)},Event});
function include(file, start, end) {
  const src = fs.readFileSync(path.join(__dirname, '..', file), 'utf8');
  const from = src.indexOf(start), to = src.indexOf(end, from);
  assert(from >= 0 && to > from);
  vm.runInContext(src.slice(from, to), ctx);
}
include('panel.go', 'function parseMbps(', 'function quotaBytes(');
include('panel.go', 'function parseProfileMiB(', 'async function editSubscriptionProfiles(');
include('panel.go', 'async function createSub(', 'async function rotateSub(');
include('access_center.js', 'let accessState=', 'function setAccessState(');
vm.runInContext("accessState={edge:'ru-a',addr:'edge.example:9443',ruPort:9444,publicTLS:true,"+
  "hub:{tls:[9443],hysteria_ports:{9443:true},anytls_ports:{9443:30444}},reality:{9443:30443}}",ctx);

const stored = [
  {seq: 1, kind:'transit', node_id:'nl', edge_node_id:'ru-b', route_port:30102},
  {seq: 2, kind:'direct', node_id:'ru-a', route_port:29444},
  {seq: 3, kind:'transit', node_id:'ru-a'},
  {seq: 4, kind:'transit', node_id:'nl', edge_node_id:'ru-a', route_port:30101},
];
function box(kind, node_id, edge_node_id) {
  return {value: JSON.stringify({kind, node_id, edge_node_id})};
}
const choices = [
  box('policy','ru-a'), box('transit','us','ru-a'), box('transit','nl','ru-a'),
  box('transit','nl','ru-b'), box('direct','ru-a'), box('direct','other')
];
const rows = ctx.subscriptionEditRows(choices, stored);
assert.deepEqual(rows.map(r => r.profile?.seq || r.option.node_id), [1, 2, 3, 4, 'us', 'other']);
assert.throws(() => ctx.subscriptionEditRows(choices.filter((_,i) => i!==3), stored), /unavailable/);

const row = rows[0];
const value = {
  '[data-cap="name"]':'Alternate', '[data-cap="volume"]':'17179869184',
  '[data-cap="down"]':'9.876544', '[data-cap="up"]':'0'
};
row.initialVolume = value['[data-cap="volume"]'];
row.initialName = value['[data-cap="name"]'];
const legacy=ctx.makeDelivery(row.option,{transport:'both',protocols:'vless'});
row.box.closest = () => ({nextElementSibling:{matches:()=>false,
  querySelector:selector => selector==='[data-delivery]'?legacy:{value:value[selector]}}});
let out = ctx.subscriptionEditValue(row,'fixture');
assert.equal(out.edit.seq,1);
assert.equal(out.edit.revision,'fixture');
assert.equal(out.edit.keep_name,true);
assert.equal(out.edit.keep_volume,true);
assert.equal(out.limit_bytes,null);
assert.equal(out.download_bps,9876544);
assert.equal(out.upload_bps,0);
assert.equal(out.transport,'both');
value['[data-cap="name"]']=' Renamed ';
value['[data-cap="volume"]']='0';
value['[data-cap="up"]']='';
out = ctx.subscriptionEditValue(row,'fixture');
assert.equal(out.edit.keep_name,false);
assert.equal(out.edit.keep_volume,false);
assert.equal(out.name,'Renamed');
assert.equal(out.limit_bytes,0);
assert.equal(out.upload_bps,null);
console.log('PASS profile order, unavailable routes, name and limits');

const route={kind:'policy',node_id:'ru-a'};
const fields=el=>el.querySelectorAll('input[data-variant]');
const selected=el=>fields(el).filter(f=>f.checked).map(f=>f.dataset.variant).join(',');
const click=(el,action)=>el.all().find(n=>n.dataset.deliveryAction===action).onclick();
const change=(el,keys)=>{
  for(const field of fields(el))field.checked=keys.includes(field.dataset.variant);
  el.dispatchEvent(new Event('change'));
};
const group=ctx.makeDelivery(route);
const ids=['tcp','ws','reality','trojan','hysteria2','anytls'];
assert.deepEqual(fields(group).map(f=>f.dataset.variant),ids);
assert(!group.all().some(n=>n.tag==='select'));
assert.equal(ctx.readDelivery(group).protocols,'only:tcp');
for(let mask=1;mask<64;mask++){
  const keys=ids.filter((_,k)=>mask&(1<<k));
  change(group,keys);
  const out=ctx.readDelivery(group);
  assert.equal(out.transport,'tcp');
  assert.equal(out.protocols,'only:'+keys.join(','));
  assert.equal(group.dataset.native,String(!!(mask&7)));
}
change(group,[]);
assert.throws(()=>ctx.readDelivery(group),/at least one/);
change(group,['hysteria2','anytls']);
assert(group.all().some(e=>e.textContent?.includes('ARA client requires VLESS')));
click(group,'all');
assert.equal(ctx.readDelivery(group).protocols,'only:'+ids.join(','));
click(group,'reset');
assert.equal(ctx.readDelivery(group).protocols,'only:tcp');
for(const [transport,protocols,want] of [
  ['tcp','vless','tcp'],['ws','vless-trojan','ws,trojan'],
  ['both','vless-anytls','tcp,ws,anytls'],['tcp-reality','vless-hysteria2','tcp,reality,hysteria2'],
  ['all','mixed',ids.join(',')],['reality','vless','reality'],
  ['tcp','only:hysteria2,anytls','hysteria2,anytls']
]){
  const el=ctx.makeDelivery(route,{transport,protocols});
  assert.equal(selected(el),want);
  assert.equal(ctx.readDelivery(el).transport,transport);
  assert.equal(ctx.readDelivery(el).protocols,protocols);
  if(!protocols.startsWith('only:')){
    click(el,'enforce');
    assert.equal(ctx.readDelivery(el).protocols,'only:'+want);
    click(el,'reset');
    assert.equal(ctx.readDelivery(el).protocols,protocols);
  }
  change(el,['ws','reality']);
  assert.equal(ctx.readDelivery(el).protocols,'only:ws,reality');
  click(el,'reset');
  assert.equal(ctx.readDelivery(el).protocols,protocols);
}
const direct=ctx.makeDelivery({kind:'direct',node_id:'ru-a'});
assert.deepEqual(fields(direct).filter(f=>!f.disabled).map(f=>f.dataset.variant),['tcp','ws']);
click(direct,'all');
assert.equal(ctx.readDelivery(direct).protocols,'only:tcp,ws');
const stale=ctx.makeDelivery({kind:'direct',node_id:'ru-a'},{transport:'tcp',protocols:'only:tcp,hysteria2'});
assert.equal(ctx.readDelivery(stale).protocols,'only:tcp,hysteria2');
change(stale,['ws','hysteria2']);
assert.throws(()=>ctx.readDelivery(stale),/unavailable/);
click(stale,'all');
assert.equal(ctx.readDelivery(stale).protocols,'only:tcp,ws');
const formats=counts=>Array.from(ctx.availableFormats(counts),pair=>pair[0]);
assert.deepEqual(formats({}),[]);
assert.deepEqual(formats({mobile:2,mixed:2,hysteria2:1,anytls:1}),['mobile','hysteria2','anytls']);
assert.deepEqual(formats({mobile:2,mixed:2,vless:2,ara:2}),['mobile','ara']);
assert.deepEqual(formats({mobile:1,mixed:2,vless:1,trojan:1,'vless-trojan':2,ara:1}),['mobile','mixed','trojan','ara']);
console.log('PASS all 63 combinations, empty selection, legacy, exact sets, unavailable choices and format filtering');

async function checkForm(){
  const form={
    elements:{share_format:{value:'mobile'}},
    querySelectorAll(selector){
      assert.equal(selector,'input[name=profile]:checked:not(:disabled)');
      return [{value:JSON.stringify(route),closest:()=>({nextElementSibling:group})}];
    }
  };
  let submitted;
  ctx.quotaBytes=()=>null;
  ctx.submitSettings=async(event,path,build)=>{
    assert.equal(path,'/api/v1/subscriptions');
    submitted=build({account_id:'demo',name:'Test',ttl_seconds:'',max_devices:'',quota_mb:''});
  };
  change(group,['hysteria2','anytls']);
  await ctx.createSub({currentTarget:form});
  assert.equal(submitted.profiles.length,1);
  assert.equal(submitted.profiles[0].protocols,'only:hysteria2,anytls');
  submitted=null;
  change(group,[]);
  await assert.rejects(ctx.createSub({currentTarget:form}),/at least one/);
  assert.equal(submitted,null);
  console.log('PASS creation serializes independent options and rejects empty sets');
}
checkForm().catch(err=>{console.error(err);process.exitCode=1});
