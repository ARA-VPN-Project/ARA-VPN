// Run with node cmd/ara-control/testdata/panel_messages.cjs. No network.
const fs=require('node:fs'),path=require('node:path'),vm=require('node:vm');
const assert=require('node:assert/strict');
const panel=fs.readFileSync(path.join(__dirname,'../panel.go'),'utf8');
const shared=fs.readFileSync(path.join(__dirname,'../../../internal/webui/webui.go'),'utf8');
const snippet=(s,a,b)=>{
  const start=s.indexOf(a),end=s.indexOf(b,start);
  assert(start>=0&&end>start);
  return s.slice(start,end);
};
async function check(lang){
  const ru='Порт 30443/TCP уже использует клиентский вход. Выберите другой порт для REALITY.';
  const en='Port 30443/TCP is used by client ingress. Choose a different port for REALITY.';
  const raw='PORT_CONFLICT: '+ru+' / '+en;
  let submit,status;
  const cancel={}, button={},body={replaceChildren(){}, append(el){status=el}};
  const form={addEventListener(_,fn){submit=fn}, querySelector(){return cancel}};
  const dialog={classList:{toggle(){}},addEventListener(){},removeEventListener(){},showModal(){this.open=true}};
  const elements={'action-form':form,'action-body':body,'action-submit':button,'action-title':{focus(){}}};
  const ctx=vm.createContext({
    pi:(a,b)=>lang==='ru'?a:b,CSRF:'',actionDialog:dialog,FormData:class extends Map{constructor(){super()}},
    document:{getElementById:id=>elements[id],createElement:()=>({setAttribute(){}})},
    fetch:async()=>({ok:false,status:409,json:async()=>({error:raw})})
  });
  vm.runInContext(snippet(shared,'async function api(','function t('),ctx);
  vm.runInContext(snippet(panel,'function panelErrorText(','function confirmAction('),ctx);
  ctx.openAction('Test',{},'Apply',()=>ctx.api('POST','/api/v1/client-transports',{}));
  await submit({submitter:button,preventDefault(){}});
  assert.equal(status.textContent,(lang==='ru'?ru:en)+' (PORT_CONFLICT)');
  assert.equal(button.disabled,false);
  assert.equal(dialog.open,true);
}
Promise.all(['ru','en'].map(check)).then(()=>console.log('PASS PORT_CONFLICT rendering in RU/EN settings dialogs'))
  .catch(err=>{console.error(err);process.exitCode=1});
