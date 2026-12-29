// Display confirmed listeners. Draft settings are never advertised as live.
let accessState={}, exitProfiles=new Map(), exitBusy=false;
const accessKinds=[['trojan','Trojan'],['reality','VLESS · REALITY'],['hysteria2','Hysteria2'],['anytls','AnyTLS']];
function ingressCapabilities(p,previous){
  const st=accessState.hub||{};
  const local=!!accessState.edge;
  const port=p?.kind==='transit'?(previous?.route_port||accessState.routes?.[p.node_id]):
    (p?.kind==='policy'?Number(accessState.addr?.split(':').pop()):accessState.ruPort);
  const ready=map=>local&&(p?!!port&&!!map?.[port]:Object.values(map||{}).some(Boolean));
  const tls=local&&(!p||accessState.publicTLS);
  const mapped=st.anytls_ports?.[port];
  return {trojan:tls&&LOCAL_TROJAN&&(!p||!!port&&(accessState.legacyTrojan||st.tls?.includes(port))),
    reality:ready(accessState.reality),hysteria2:tls&&ready(st.hysteria_ports),
    anytls:tls&&ready(st.anytls_ports)&&(!p||Number.isInteger(mapped)&&mapped>0&&mapped<=65535&&mapped!==port)};
}
function availableFormats(counts){
  const native=['ara',pi('Клиент ARA','ARA client')];
  if(!counts)return [['mobile',pi('Автоматически','Automatic')],native];
  const types=[['vless','VLESS'],['trojan','Trojan'],['hysteria2','Hysteria2'],['anytls','AnyTLS']];
  const present=types.filter(([id])=>counts[id]>0);
  const all=present.map(([id])=>id).join('-');
  const formats=[], seen=new Set();
  const add=(id,label,signature=id)=>{
    if(!(counts[id]>0)||!signature||seen.has(signature))return;
    seen.add(signature);formats.push([id,label+' · '+counts[id]]);
  };
  // Explicit choices can make the configured and the full export identical.
  // Never infer that two different protocols match from their counts alone.
  const configured=counts.mobile===counts.mixed?all:
    (counts.mobile===counts.vless?'vless':'mobile');
  add('mobile',types.find(([id])=>configured===id)?.[1]||pi('По настройкам подписки','As configured'),configured);
  if(present.length>1)add('mixed',pi('Все доступные протоколы','All available protocols'),all);
  for(const [id,title] of present)add(id,title);
  for(const [id,title] of present)if(id!=='vless'&&counts.vless)add('vless-'+id,'VLESS + '+title);
  if(counts.trojan&&counts.hysteria2)add('trojan-hysteria2','Trojan + Hysteria2');
  add(...native);
  return formats;
}
const deliveryChoices=[
  ['tcp','TCP · TLS'],['ws','WebSocket · TLS'],['reality','REALITY'],
  ['trojan','Trojan'],['hysteria2','Hysteria2'],['anytls','AnyTLS']
];
function selectedVariants(prev,caps){
  if(!prev)return ['tcp'];
  const protocols=prev.protocols||'vless';
  if(protocols.startsWith('only:'))return protocols.slice(5).split(',');
  const variants={tcp:['tcp'],ws:['ws'],both:['tcp','ws'],reality:['reality'],
    'tcp-reality':['tcp','reality'],all:['tcp','ws','reality']}[prev.transport||'tcp']||[];
  if(prev.transport==='reality')return variants;
  const extras=protocols==='mixed'?deliveryChoices.slice(3).map(([id])=>id).filter(id=>caps[id]):
    protocols.split('-').filter(id=>id!=='vless');
  return variants.concat(extras);
}
function makeDelivery(profile,prev){
  const caps={tcp:true,ws:true,...ingressCapabilities(profile,prev)};
  const original=selectedVariants(prev,caps);
  const box=document.createElement('div');box.className='ac-delivery';box.dataset.delivery='';
  if(prev){
    box.dataset.savedTransport=prev.transport||'tcp';
    box.dataset.savedProtocols=prev.protocols||'vless';
  }
  const header=document.createElement('div'), count=document.createElement('strong');
  header.className='ac-delivery-head';
  const action=(id,label,choose)=>{
    const button=document.createElement('button');button.type='button';button.className='secondary';
    button.dataset.deliveryAction=id;button.textContent=label;
    button.onclick=()=>{
      if(id==='reset')delete box.dataset.enforce;
      for(const field of fields)field.checked=choose(field.dataset.variant);
      box.dispatchEvent(new Event('change',{bubbles:true}));
    };
    return button;
  };
  const fields=[];
  const all=action('all',pi('Все доступные','All available'),id=>!!caps[id]);
  const reset=action('reset',pi('Сбросить','Reset'),id=>original.includes(id));
  header.append(count,all,reset);box.append(header);
  for(const [from,title] of [[0,'VLESS'],[3,pi('Другие протоколы','Other protocols')]]){
    const group=document.createElement('div'), caption=document.createElement('strong');
    group.className='ac-delivery-group';group.setAttribute('role','group');group.setAttribute('aria-label',title);
    caption.textContent=title;group.append(caption);
    for(const [id,label] of deliveryChoices.slice(from,from+3)){
      const row=document.createElement('label'), check=document.createElement('input'), text=document.createElement('span');
      row.className='ac-choice';check.type='checkbox';check.dataset.variant=id;
      check.defaultChecked=check.checked=original.includes(id);
      text.textContent=label;
      if(!caps[id]){
        row.classList.add('unavailable');check.dataset.unavailable='';
        const badge=document.createElement('small');
        badge.textContent=!accessState.edge?pi('Нет локального входа','No local ingress'):
          (!accessState.publicTLS&&id!=='reality')?pi('Нужен публичный TLS','Public TLS required'):
          !accessState.hub?.tls?.length||accessState.hub.state==='offline'?pi('Нет отчёта о портах','No port report'):
          !accessState.hub.current?.[id]?pi('Включите в «Сети»','Enable in Network'):
          pi('Нет порта для маршрута','No port on this route');
        text.append(badge);
      }
      fields.push(check);row.append(check,text);group.append(row);
    }
    box.append(group);
  }
  // A legacy preset can have the same visible checkboxes as an exact grant.
  // Allow opting into enforcement even if the displayed choices are unchanged.
  let enforce;
  if(prev&&!box.dataset.savedProtocols.startsWith('only:')){
    enforce=document.createElement('button');enforce.type='button';enforce.className='secondary';
    enforce.dataset.deliveryAction='enforce';
    enforce.textContent=pi('Разрешить только отмеченные','Allow only selected options');
    enforce.onclick=()=>{box.dataset.enforce='1';box.dispatchEvent(new Event('change',{bubbles:true}))};
    box.append(enforce);
  }
  const hint=document.createElement('small');hint.className='ac-delivery-hint';hint.setAttribute('role','status');box.append(hint);
  const current=()=>fields.filter(f=>f.checked).map(f=>f.dataset.variant).join(',');
  box.dataset.initial=current();
  const sync=()=>{
    for(const field of fields)field.disabled=!caps[field.dataset.variant]&&!field.checked;
    const picked=fields.filter(f=>f.checked);
    const changed=current()!==box.dataset.initial||!!box.dataset.enforce;
    const stale=picked.some(f=>!caps[f.dataset.variant]);
    const vless=picked.filter(f=>['tcp','ws','reality'].includes(f.dataset.variant));
    const native=vless.some(f=>caps[f.dataset.variant]);
    box.dataset.native=String(native);
    reset.disabled=!changed;
    all.disabled=fields.every(f=>f.checked===!!caps[f.dataset.variant]);
    count.textContent=pi('Выбрано · ','Selected · ')+picked.length;
    const notes=[];
    if(enforce){
      enforce.hidden=changed;
      enforce.disabled=stale;
      if(!changed)notes.push(pi('Ранее выданные подключения действуют. Чтобы ограничить доступ, оставьте нужные варианты и сохраните выбор.','Legacy subscription format. Previously issued credentials may still work.'));
    }
    if(!picked.length)notes.push(pi('Выберите хотя бы один вариант.','Choose at least one option.'));
    else {
      if(stale)notes.push(changed?
        pi('Снимите отметки с недоступных вариантов или сбросьте изменения.','Deselect unavailable options or reset your changes.'):
        pi('Недоступные варианты сохранены. Пока вход не подтверждён, они не появятся в ссылке.','Unavailable options are saved. They will appear once the listener is ready.'));
      if(!vless.length)notes.push(pi('Только для сторонних приложений. Клиенту ARA нужен VLESS.','External apps only. The ARA client requires VLESS.'));
      if(native&&!accessState.publicTLS&&!picked.some(f=>f.dataset.variant==='reality'&&caps.reality))
        notes.push(pi('Если сертификат выдан вашим центром сертификации, используйте клиент ARA.','Use the ARA client for TLS with a private certificate authority.'));
    }
    hint.textContent=notes.join(' ');hint.hidden=!notes.length;
    hint.classList.toggle('attention',!native||stale);
  };
  box.addEventListener('change',sync);sync();
  return box;
}
function readDelivery(el){
  const group=el.matches('[data-delivery]')?el:el.querySelector('[data-delivery]');
  const fields=[...group.querySelectorAll('input[data-variant]')].filter(f=>f.checked);
  const ids=fields.map(f=>f.dataset.variant).join(',');
  if(!ids)throw new Error(pi('Выберите хотя бы один вариант на каждом маршруте.','Choose at least one option on each route.'));
  if(!group.dataset.enforce&&group.dataset.savedTransport&&group.dataset.initial===ids)
    return {transport:group.dataset.savedTransport,protocols:group.dataset.savedProtocols};
  if(fields.some(f=>f.dataset.unavailable!==undefined))
    throw new Error(pi('Снимите отметки с недоступных вариантов или сбросьте изменения.','Deselect unavailable options or reset your changes.'));
  return {transport:'tcp',protocols:'only:'+ids};
}
function setAccessState(subs,nodes,profiles){
  accessState={edge:subs.local_edge,hub:subs.client_transports||{},routes:subs.ready_routes||subs.route_ports,
    ruPort:subs.ru_port,publicTLS:subs.public_tls,legacyTrojan:subs.legacy_trojan,
    addr:nodes.find(n=>n.id===subs.local_edge)?.ingress_addr,reality:subs.reality_ports};
  exitProfiles=new Map(profiles.map(p=>[p.id,p]));
  showIngress(accessState.hub);void refreshExits();
}
function showIngress(st,pending=false){
  const el=document.getElementById('ac-hub'),local=!!accessState.edge;
  const online=local&&!!st.tls?.length&&st.state!=='offline';
  const ok=online&&['running','idle'].includes(st.state);
  const help=!local?pi('Для выдачи подключений укажите входной узел этой панели.','Select the local ingress for this panel first.'):
    !online?pi('Нет свежего отчёта о протоколах. Управление дополнительными входами временно недоступно.','No recent protocol report. Additional listener settings are temporarily unavailable.'):
    !ok?pi('Не удалось применить настройки. Проверьте порты, сертификат и адрес входа.','Could not apply settings. Check the ports, certificate and ingress address.'):
    pi('Выберите нужные протоколы в каждой подписке.','Choose the protocols for each subscription.');
  const caps=ingressCapabilities();
  const active=online?[['vless','VLESS · TCP / WS'],...accessKinds.filter(([id])=>caps[id])]:[];
  const chips=active.map(([,label])=>'<span class="ac-chip on">'+label+'</span>').join('');
  const describe=(title,map,udp=false)=>Object.keys(map||{}).length?'<small>'+title+' · '+esc(Object.entries(map).map(([k,v])=>udp?k:k+' → '+v).join(', '))+'</small>':'';
  const ports=online?describe('REALITY · TCP',st.reality_ports)+describe('AnyTLS · TCP',st.anytls_ports)+describe('Hysteria2 · UDP',st.hysteria_ports,true)+
    (st.current?.reality?'<small>REALITY · SNI · '+esc(realitySites[st.current.reality_site]||st.own_sni||pi('Свой TLS-сервис','Own TLS service'))+'</small>':''):'';
  const action=online?'<button type="button" onclick="configureIngress().catch(panelError)" '+(pending?'disabled':'')+'>'+
    (pending?pi('Проверяем…','Checking…'):pi('Настроить','Configure'))+'</button>':
    '<button type="button" class="secondary" onclick="loadAll().catch(panelError)">'+pi('Обновить','Refresh')+'</button>';
  const content=chips?'<div class="ac-inner"><div class="ac-chips" aria-label="'+pi('Протоколы входа','Ingress protocols')+'">'+chips+'</div>'+
    (ports?'<details><summary>'+pi('Порты и адреса','Ports and addresses')+'</summary>'+ports+'</details>':'')+'</div>':'';
  el.innerHTML='<header><div><h2>'+pi('Подключения клиентов','Client connections')+'</h2><p>'+help+'</p></div>'+action+'</header>'+content;
}
async function configureIngress(){
  const url='/api/v1/client-transports', st=await api('GET',url);
  if(!st.tls?.length||st.state==='offline')throw new Error(pi('Нет свежего отчёта Edge.','No fresh Edge status.'));
  const el=document.createElement('div');el.className='ac-form';
  const notes={trojan:pi('Использует существующий порт TLS.','Shares the TLS port.'),reality:pi('Ключи создаются автоматически. Нужен отдельный TCP-порт.','Keys are generated automatically. Needs a separate TCP port.'),hysteria2:pi('Для сетей с UDP. Номер порта тот же, что у TLS.','For networks with UDP. Uses the same port number as TLS.'),anytls:pi('Дополнительный TCP-порт для совместимых приложений.','An extra TCP port for compatible apps.')};
  el.innerHTML='<p>'+pi('Эти настройки действуют на весь входной узел. Если выключить протокол, он станет недоступен и в старых подписках.','Settings apply to this ingress node. Disabling a protocol also affects existing subscriptions.')+'</p>'+
    '<button class="secondary" type="button">'+pi('Выбрать всё','Select all')+'</button>'+
    accessKinds.map(([id,label])=>'<label class="ac-option"><input type="checkbox" name="'+id+'" '+(st.current?.[id]?'checked':'')+'><span><strong>'+label+'</strong><small>'+notes[id]+'</small></span></label>').join('')+
    '<details><summary>'+pi('Порты и сеть','Ports and network')+'</summary><label>'+pi('Первый порт для пар REALITY и AnyTLS','First port for REALITY and AnyTLS pairs')+
    '<input type="number" min="1024" max="65400" required name="base" value="'+Number(st.current?.base||30443)+'"></label></details>'+
    '<small>'+pi('Входные порты TLS — ','TLS ports — ')+esc(st.tls.join(', '))+pi('. Проверьте межсетевой экран отдельно. Изменение портов может прервать новые подключения.','. Check the firewall separately. Port changes can interrupt new connections.')+'</small>';
  const reality=el.querySelector('input[name=reality]');
  const own=st.own_sni?'SNI · '+st.own_sni+'  →  '+st.own_sni+':'+st.tls[0]:pi('Основной вход TLS','Primary TLS listener');
  const site=realitySitePicker(st.current?.reality_site,own);
  reality.closest('label').after(site);
  const toggleSite=()=>site.hidden=!reality.checked;
  reality.addEventListener('change',toggleSite);toggleSite();
  el.querySelector('button').onclick=()=>{
    el.querySelectorAll('input[type=checkbox]').forEach(x=>x.checked=true);
    toggleSite();
  };
  let desired;
  const matches=actual=>Object.keys(desired).every(k=>actual?.[k]===desired[k])&&
    (actual?.reality_site||'')===(desired.reality_site||'');
  if(!await openAction(pi('Как смогут подключаться клиенты','Client connections'),el,pi('Включить выбранное','Apply selection'),async form=>{
    desired={base:Number(form.base)};
    for(const [key] of accessKinds)desired[key]=!!form[key];
    if(desired.reality&&site.value)desired.reality_site=site.value;
    const live=await api('GET',url);
    if(JSON.stringify(st.tls)!==JSON.stringify(live.tls)||JSON.stringify(st.current)!==JSON.stringify(live.current))throw new Error(pi('Пока окно было открыто, настройки поменялись. Откройте их ещё раз.','Settings changed. Reopen this dialog.'));
    const plan=await api('POST',url,{settings:desired});
    if(!plan.plan_hash||!matches(plan.settings))throw new Error(pi('План изменился. Откройте настройки заново.','Plan changed. Reopen settings.'));
    await api('POST',url,plan);
  }))return;
  showIngress(st,true);
  try{
    for(let i=0;i<10;i++){
      await new Promise(resolve=>setTimeout(resolve,1500));
      const next=await api('GET',url);
      if(['running','idle'].includes(next.state)&&matches(next.current)){
        await loadAll();panelMessage(pi('Edge подтвердил настройки.','Edge confirmed the settings.'));return;
      }
    }
    panelMessage(pi('Нет подтверждения от Edge. Проверьте доступность портов и журнал.','Edge did not confirm. Check ports and the event log.'),true);
  }finally{showIngress(accessState.hub)}
}
let liveExitSummary;
function exitCount(healthy,total,stale){
  return pi('Доступно выходов ','Exits reachable ')+healthy+pi(' из ',' of ')+total+
    (stale?' · '+pi('Без свежих проверок ','Missing recent probes ')+stale:'');
}
function applyLiveExitSummary(){
  const target=document.querySelector('#ov-summary b');
  if(!target||!liveExitSummary)return;
  const {nodes,at}=liveExitSummary;
  const fresh=Date.now()-at<=15000?nodes.filter(n=>n.state!=='stale'):[];
  target.textContent=fresh.length?exitCount(fresh.filter(n=>n.state==='healthy').length,nodes.length,nodes.length-fresh.length):
    pi('Нет свежих проверок Edge','No fresh Edge probes');
}
function exitBadge(item){
  const state=item.state, labels={healthy:pi('Доступен','Online'),down:pi('Недоступен','Down'),suspect:pi('Работает нестабильно','Unstable'),recovering:pi('Восстановление','Recovering'),quarantined:pi('Карантин','Quarantined'),stale:pi('Данные устарели','Stale')};
  const ms=Number.isFinite(item.probe_ms)&&state!=='stale'?' · '+Math.round(item.probe_ms)+pi(' мс',' ms'):'';
  return '<span class="ac-chip '+(state==='healthy'?'on':state==='down'?'bad':'')+'">'+esc(labels[state]||pi('Нет данных','Unknown'))+ms+'</span>';
}
function exitCard(n){
  const t=n.transit, backup=t?.active&&t.preferred!==t.active;
  const pathName=id=>exitProfiles.has(id)?transportLabel(exitProfiles.get(id)):id.slice(-10);
  return '<article class="ac-exit"><div class="ac-footer"><strong>'+esc(countryLabel(n.country)||n.id)+'</strong>'+exitBadge(n)+'</div>'+
    '<small>'+esc(n.id)+(n.probe_at&&n.state!=='stale'?' · '+esc(new Date(n.probe_at).toLocaleTimeString()):'')+'</small>'+
    (t?'<div class="ac-mode">'+(t.auto?pi('Автоматический выбор','Automatic'):pi('Вручную','Manual'))+' · '+
      (t.active?(backup?pi('резервный канал','using backup'):pi('основной канал','primary')):pi('нет активного канала','no active path'))+'</div>'+
      (t.adapters||[]).map(a=>'<div class="ac-footer"><span>'+(a.profile_id===t.active?'✓ ':'')+esc(pathName(a.profile_id))+'</span>'+exitBadge(a)+'</div>').join(''):'')+
    (t?pairCardContent(t.link_id):'')+(n.pendingLinks||[]).map(pendingLinkRows).join('')+'</article>';
}
async function refreshExits(){
  if(exitBusy||document.hidden||(document.getElementById('sec-overview').hidden&&document.getElementById('sec-network').hidden))return;
  exitBusy=true;
  try{
    const [result,reserves]=await Promise.all([
      api('GET','/api/v1/observed-exits').catch(()=>({fresh:false})),
      api('GET','/api/v1/links/backbones').catch(()=>null)
    ]);
    const nodes=result.fresh?(result.nodes||[]):[];
    updateTransitStatus(nodes);
    updatePairStatus(reserves);
    const exits=withConfiguredExits(nodes);
    liveExitSummary={nodes:exits,at:Date.now()};
    applyLiveExitSummary();
    const external=exits.filter(n=>n.role==='foreign'||n.transit||n.pendingLinks);
    document.getElementById('exit-live').innerHTML='<div class="ac-footer"><h2>'+pi('Внешние выходные узлы','External exits')+'</h2><a href="#network">'+pi('Управлять связями','Manage links')+' →</a></div>'+
      (!external.length?'<p class="muted">'+(result.fresh?pi('Добавьте выходной узел в разделе «Сеть».','Add the first exit in Network.'):pi('Нет актуальных данных от входного узла. Проверьте настройки мониторинга.','No recent Edge report. Check ingress monitoring.'))+'</p>':
      '<div class="ac-grid">'+external.map(exitCard).join('')+'</div><small>'+pi('Задержка измеряется между входным и выходным узлами. Доступность сайтов проверяется отдельно.','Timing measures ingress to exit. Website reachability is separate.')+'</small>');
  }finally{exitBusy=false}
}
document.getElementById('ov-refresh').addEventListener('click',refreshExits);
window.addEventListener('hashchange',refreshExits);
document.addEventListener('visibilitychange',refreshExits);
setInterval(refreshExits,6000);

function saveLocalJSON(name,value){
  const href=URL.createObjectURL(new Blob([JSON.stringify(value,null,2)+'\n'],{type:'application/json'}));
  const link=document.createElement('a');link.download=name;link.href=href;link.click();setTimeout(()=>URL.revokeObjectURL(href),3000);
}
async function exitPageWizard(){
  const form=document.createElement('div');form.className='ac-form';
  form.innerHTML='<p>'+pi('Страница будет общедоступна. Перед запуском проверьте адрес и сертификат.','This page is public. Leave it off until you verify the address and certificate.')+'</p>'+
    '<label>'+pi('Домен сайта','Website domain')+'<input name="server_name" placeholder="exit.example" required maxlength="253"></label>'+
    '<label>'+pi('IP-адрес сервера и свободный порт','Server IP and free port')+'<input name="listen" placeholder="192.0.2.10:8443" required></label>'+
    '<label>'+pi('Заголовок','Title')+'<input name="title" maxlength="120"></label><label>'+pi('Сообщение','Message')+'<textarea name="text" maxlength="2000"></textarea></label>'+
    '<div class="ac-sample"><strong></strong><p></p></div>'+
    '<details><summary>'+pi('Пути к сертификату и закрытому ключу','Certificate paths')+'</summary><label>fullchain.pem<input name="cert_file" value="/etc/ara-site/fullchain.pem" required></label><label>privkey.pem<input name="key_file" value="/etc/ara-site/privkey.pem" required></label></details>'+
    '<label class="ac-option"><input name="enabled" type="checkbox">'+pi('Разрешить запуск после проверки','Enable startup after checking')+'</label>'+
    '<small>'+pi('Для запуска сайта скопируйте файл в каталог /etc/ara-site/ на выходном узле и выполните указанные команды.','Download the file to the exit under /etc/ara-site/ and run the commands below. Downloading alone does not start the site.')+'</small>'+
    '<code>ara site check --config /etc/ara-site/site.json</code><code>ara site serve --config /etc/ara-site/site.json</code>';
  const input=k=>form.querySelector('[name="'+k+'"]');
  input('title').value=pi('Сайт временно недоступен','We’ll be back soon');
  input('text').value=pi('Ведутся технические работы. Попробуйте открыть страницу позже.','We’re updating this site. Please try again later.');
  form.oninput=()=>{form.querySelector('.ac-sample strong').textContent=input('title').value;form.querySelector('.ac-sample p').textContent=input('text').value};form.oninput();
  await openAction(pi('Сайт на выходном узле','Exit website'),form,pi('Скачать site.json','Download site.json'),values=>{
    const v={...values,enabled:!!values.enabled};
    v.server_name=v.server_name.trim().toLowerCase();v.listen=v.listen.trim();
    const m=/^(\[[0-9a-fA-F:]+\]|\d+\.\d+\.\d+\.\d+):(\d{1,5})$/.exec(v.listen);
    if(!m||Number(m[2])<1||Number(m[2])>65535||['0.0.0.0','[::]'].includes(m[1])||
      v.server_name.split('.').some(x=>!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(x))||
      !v.cert_file.startsWith('/')||!v.key_file.startsWith('/')||v.cert_file===v.key_file)
      throw new Error(pi('Проверьте домен, IP-адрес и порт. Укажите отдельные файлы для сертификата и закрытого ключа.','Check domain, address, port and paths to two separate files.'));
    if(LANG==='en'){v.text_en=v.text;v.title_en=v.title}
    saveLocalJSON('site.json',v);
  });
}

let peers=[],logSequence=0;
async function loadEventLinks(){
  const area=document.getElementById('event-links');
  try{
    peers=(await api('GET','/api/v1/panel/event-links')).links||[];
    area.replaceChildren();
    for(const grant of peers){
      const row=document.createElement('div');row.className='ac-footer';
      const text=document.createElement('span'),edit=document.createElement('button');
      text.textContent=grant.peer+' · '+(grant.share?grant.receive?pi('В обе стороны','Both ways'):pi('Только отправка','Sharing only'):grant.receive?pi('Только получение','Receiving only'):pi('Обмен выключен','Sharing off'));
      edit.textContent=pi('Обмен событиями','Event access');edit.className='secondary';edit.type='button';
      edit.onclick=()=>editEventLink(grant);row.append(text,edit);area.append(row);
    }
    buildLog();
  }catch{area.textContent=pi('Не удалось проверить разрешения.','Could not check permissions.');peers=[];buildLog()}
}
async function editEventLink(grant){
  const el=document.createElement('div');el.className='ac-form';
  el.innerHTML='<p>'+pi('По запросу связанная панель увидит до 128 последних событий вашей сети, включая названия узлов и каналов, их состояние и задержку. События других панелей не передаются.','Panels show up to 128 recent local network events on demand. A peer can see node and path identifiers, states and timing. Imported data is never re-shared.')+'</p>'+
    '<label class="ac-option"><input name="share" type="checkbox" '+(grant.share?'checked':'')+'>'+pi('Разрешить просмотр событий этой панели','Share my events')+'</label>'+
    '<label class="ac-option"><input name="receive" type="checkbox" '+(grant.receive?'checked':'')+'>'+pi('Получать события связанной панели','Receive their events')+'</label>'+
    '<label>'+pi('Адрес панели по HTTPS','Panel HTTPS address')+'<input name="origin" type="url" required placeholder="https://panel.example:29445"></label>'+
    '<small>'+pi('На одной панели разрешите просмотр событий, на другой включите получение. Для IPv6 укажите домен с записью AAAA или IP-адрес в квадратных скобках. Адрес должен совпадать с данными сертификата.','Enable receive on the reader and share on the sender. For IPv6 use a domain with AAAA or a bracketed address matching the certificate.')+'</small>';
  const url=el.querySelector('[name=origin]'),box=el.querySelector('[name=receive]');
  url.value=grant.origin||'';box.onchange=()=>{url.disabled=!box.checked;url.parentElement.hidden=!box.checked};box.onchange();
  if(await openAction(grant.peer,el,pi('Сохранить','Save'),v=>api('POST','/api/v1/panel/event-links',{peer:grant.peer,share:!!v.share,receive:!!v.receive,origin:v.origin||''})))await loadEventLinks();
}
function eventText(value){
  const labels={adapter:['Туннель','Tunnel'],edge:['Вход','Ingress'],report:['Выход','Exit service'],state:['Состояние','State'],active:['Активен','Active'],inactive:['Выключен','Inactive'],activating:['Запуск','Starting'],failed:['Ошибка','Failed'],unknown:['Неизвестно','Unknown'],failover:['Переход на резерв','Failover'],recovery:['Связь восстановлена','Recovered'],stale:['Нет свежих данных','Stale'],errors:['Ошибки','Errors'],warnings:['Предупреждения','Warnings'],restarts:['Перезапуски','Restarts'],healthy:['Доступен','Online'],down:['Недоступен','Down'],suspect:['Работает нестабильно','Unstable'],recovering:['Восстановление','Recovering'],quarantined:['Карантин','Quarantined']};
  return Object.hasOwn(labels,value)?pi(...labels[value]):value;
}
function buildLog(){
  const el=document.getElementById('ac-log');logSequence++;
  el.innerHTML='<div class="ac-toolbar"><select aria-label="'+pi('Панель','Panel')+'"></select><input type="search" placeholder="'+pi('Узел или событие','Node or event')+'">'+
    '<button type="button" class="secondary">'+pi('Обновить','Refresh')+'</button><button type="button" class="secondary">↓ JSON</button></div><div class="ac-reports"></div><div class="table-scroll ac-events"></div>';
  const panels=el.querySelector('select'),search=el.querySelector('input'),[refresh,save]=el.querySelectorAll('button'),table=el.querySelector('.ac-events'),reports=el.querySelector('.ac-reports');
  panels.add(new Option(pi('Эта панель','This panel'),''));
  for(const p of peers)if(p.receive)panels.add(new Option(p.peer,p.peer));
  let rows=[];
  const fields=e=>[new Date(e.at).toLocaleString(),e.node,eventText(e.source),eventText(e.event),eventText(e.state),e.profile||'',e.count||'',Number.isFinite(e.probe_ms)?Math.round(e.probe_ms)+pi(' мс',' ms'):''];
  const filtered=()=>rows.filter(e=>fields(e).join(' ').toLowerCase().includes(search.value.trim().toLowerCase()));
  const render=()=>{
    const list=filtered();save.disabled=!list.length;
    const cols=[pi('Время','Time'),pi('Узел','Node'),pi('Источник','Source'),pi('Событие','Event'),pi('Состояние','State'),pi('Канал','Path'),pi('Количество','Count'),pi('Отклик','RTT')];
    table.innerHTML=list.length?'<table><thead><tr>'+cols.map(c=>'<th>'+c+'</th>').join('')+'</tr></thead><tbody>'+list.map(e=>'<tr>'+fields(e).map(x=>'<td>'+esc(x)+'</td>').join('')+'</tr>').join('')+'</tbody></table>':'<p class="muted">'+pi('Нет подходящих событий.','No matching events.')+'</p>';
  };
  search.oninput=render;save.onclick=()=>saveLocalJSON('ara-events.json',{peer:panels.value||null,events:filtered()});
  refresh.onclick=panels.onchange=async()=>{
    const seq=++logSequence;rows=[];save.disabled=true;reports.replaceChildren();table.textContent=pi('Проверяем…','Checking…');
    try{
      const data=await api('GET',panels.value?'/api/v1/panel/events?peer='+encodeURIComponent(panels.value):'/api/v1/node-events');
      if(logSequence!==seq)return;
      rows=data.events||[];render();
      reports.innerHTML=Object.entries(data.reports||{}).map(([id,r])=>'<span class="ac-chip">'+esc(id)+' · '+esc(eventText(r.state))+' · '+esc(new Date(r.received).toLocaleString())+'</span>').join('');
    }catch{if(logSequence===seq)table.textContent=pi('Журнал недоступен. Проверьте разрешения обеих панелей и HTTPS.','Events unavailable. Check both panels’ permissions and HTTPS.')}
  };
  if(!document.getElementById('sec-settings').hidden)void refresh.onclick();
}
window.addEventListener('hashchange',()=>{if(location.hash==='#settings')document.querySelector('#ac-log button')?.click()});

async function previousDraft(){
  try{
    const v=await api('GET','/api/v1/policy/previous');
    if(!await confirmAction(pi('Загрузить предыдущие правила?','Load previous rules?'),pi('Предыдущая версия заменит текущий черновик. Проверьте правила перед сохранением.','This replaces your unsaved draft. Review before saving.')))return;
    DRAFT=v;DRAFT_REV=v.revision;renderRoutes();
  }catch(e){panelError(new Error(e.message.includes('NO_PREVIOUS')||e.message.includes('404')?pi('Предыдущая версия правил недоступна.','No previous rules yet.'):e.message))}
}

async function checkClientPath(profile){
  const body=document.createElement('div');body.className='ac-form';
  const [ob,status]=await Promise.all([api('GET','/api/v1/observed-exits'),api('GET','/api/v1/client-transports')]);
  const pinned=profile.kind==='transit'&&!!profile.route_port;
  const ingress=profile.route_port||Number(profile.ingress_addr?.split(':').pop());
  const known=status.tls?.includes(ingress);
  body.innerHTML='<strong>'+pi('1 · Вход','1 · Ingress')+'</strong><span>'+esc(profile.ingress_addr)+' · '+(known?pi('порт указан в отчёте входного узла','port reported by Edge'):pi('порт не подтверждён','port unconfirmed'))+'</span>'+
    '<strong>'+pi('2 · Маршрут и выход','2 · Route and exit')+'</strong>';
  const matches=(ob.fresh?ob.nodes||[]:[]).filter(n=>pinned?n.id===profile.node_id:profile.kind==='direct'?n.role==='ru':n.role==='foreign');
  body.innerHTML+=(matches.length?matches.map(exitCard).join(''):'<small>'+pi('Нет свежих данных для этого маршрута.','No fresh report for this route.')+'</small>')+
    '<strong>'+pi('3 · UDP и интернет','3 · UDP and internet')+'</strong>'+
    '<small>'+pi('Проверьте UDP и доступ к сайту с устройства пользователя. Панель проверяет только соединение между узлами.','No end-to-end device test. Tunnel probes do not verify UDP or website reachability.')+'</small>';
  if(!pinned&&profile.kind!=='direct'){
    const label=document.createElement('label'),input=document.createElement('input'),result=document.createElement('p'),test=document.createElement('button');
    label.textContent=pi('Домен для проверки действующих правил панели','Domain to check against saved panel rules');
    input.placeholder='example.com';label.append(input);test.type='button';test.className='secondary';test.textContent=pi('Показать маршрут','Show route');
    test.onclick=async()=>{
      try{
        const candidate=await api('GET','/api/v1/policy');
        const resp=await api('POST','/api/v1/policy/preview',{candidate,proto:'tcp',domain:input.value.trim(),port:443});
        result.textContent=(resp.matched_rule_id||pi('По умолчанию','Default'))+' → '+routeLabel(resp.actual_action,resp.exit_id)+(resp.exit_id?' · '+resp.exit_id:'');
      }catch(e){result.textContent=e.message}
    };
    body.append(label,test,result);
  }
  await openAction(pi('Проверить маршрут клиента','Check client path'),body,pi('Закрыть','Close'),null,true);
}
