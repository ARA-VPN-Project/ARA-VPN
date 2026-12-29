// The panel edits desired transit profiles. Running sing-box listeners are
// deployed separately, after the operator has checked the staged pair.
const transitNames={vless:'VLESS',trojan:'Trojan',anytls:'AnyTLS',hysteria2:'Hysteria2'};
function transportLabel(p){
  const stream=({ws:'WebSocket',grpc:'gRPC'})[p.stream]||String(p.transport).toUpperCase();
  const mode=p.security==='reality'?(p.tls?.flow?'REALITY · Vision':'REALITY'):stream+' · TLS';
  return (transitNames[p.protocol]||p.protocol)+' · '+mode;
}
function transitVariants(c){
  if(!c) return [];
  const variants=(c.streams||[c.transport]).map(id=>[id,(({ws:'WebSocket',grpc:'gRPC'})[id]||id.toUpperCase())+' · TLS']);
  if(c.securities?.includes('reality')){
    variants.push(['reality','REALITY']);
    if(c.reality_flows?.includes('xtls-rprx-vision')) variants.push(['vision','REALITY · Vision']);
  }
  return variants;
}
function transitChoices(form,name,items,onChange){
  const group=form.querySelector('[data-options="'+name+'"]');
  group.replaceChildren();
  for(const [id,title] of items){
    const label=document.createElement('label'),input=document.createElement('input');
    input.type='radio';input.name=name;input.value=id;input.required=true;
    input.defaultChecked=!group.childElementCount;
    input.onchange=onChange;
    label.append(input,document.createTextNode(title));
    group.append(label);
  }
}
function renderProfiles(ps,caps){
  const tags=(caps.transit||[]).map(c=>'<span class="protocol-tag">'+esc(transitNames[c.protocol]||c.protocol)+'</span>').join('');
  const list=ps.length?'<div class="table-scroll"><table><tr><th>'+pi('Выход','Exit')+'</th><th>'+pi('Профиль','Profile')+'</th><th></th></tr>'+
    ps.map(p=>'<tr><td>'+esc(p.node_id)+'</td><td>'+esc(transportLabel(p))+
      '<small class="transit-meta">'+esc([p.tls?.server_name,p.ws_path,p.grpc_service].filter(Boolean).join(' · '))+'</small>'+
      '<code class="transit-meta">'+esc(p.id)+'</code></td>'+
      '<td>'+(p.revoked_at?'<span class="pill bad">'+pi('Отозван','Revoked')+'</span>':'<button class="secondary" data-id="'+esc(p.id)+'" onclick="revokeProfile(this)">'+pi('Отозвать','Revoke')+'</button>')+'</td></tr>').join('')+'</table></div>':
    '<p class="network-empty">'+pi('Сохранённых профилей пока нет.','No saved profiles yet.')+'</p>';
  return '<div class="protocol-tags">'+tags+'</div>'+list;
}
function renderTransitForm(nodes,caps){
  nodes=nodes.filter(n=>!n.revoked_at&&n.role==='foreign');
  const protocols=caps.transit||[],dialog=document.getElementById('profile-editor');
  document.getElementById('new-profile').disabled=!nodes.length||!protocols.length;
  if(dialog.open||!nodes.length||!protocols.length)return;
  dialog.innerHTML='<form class="settings-form"><header><h2 id="profile-editor-title">'+pi('Транспорт между узлами','Node transport')+'</h2>'+
    '<p>'+pi('Для каждого канала создайте профиль. Приоритет задаётся в настройках связи.','Create a profile for each channel. Choose your primary and backups in the link settings.')+'</p></header>'+
    '<label>'+pi('Выход','Exit')+'<select name="node_id" required></select></label>'+
    '<label>'+pi('Имя сервера (SNI)','Server name (SNI)')+'<input name="server_name" required placeholder="exit.example" autocomplete="off"></label>'+
    '<fieldset class="transit-wide transit-choices"><legend>'+pi('Протокол','Protocol')+'</legend><div data-options="protocol"></div></fieldset>'+
    '<fieldset class="transit-wide transit-choices"><legend>'+pi('Транспорт и защита','Transport and security')+'</legend><div data-options="variant"></div></fieldset>'+
    '<input type="hidden" name="reality_site">'+
    '<p class="transit-hint" aria-live="polite"></p>'+
    '<label class="transit-wide">'+pi('Порт собственного TLS-сервиса на выходном узле','Port of your TLS server on the exit IP')+'<input type="number" min="1" max="65535" name="reality_handshake_port" value="443"></label>'+
    '<details class="settings-details transit-wide"><summary>'+pi('Дополнительно','Advanced')+'</summary><div class="settings-form">'+
    '<small class="transit-wide">'+pi('Для связи только по IPv6 при подготовке укажите','For IPv6-only transit, render with')+' <code>--ipv6-only --endpoint &apos;[2001:db8::10]:30443&apos;</code>. '+pi('Подставьте свой IPv6, в SNI оставьте имя выхода.','Use your exit IPv6 and keep its hostname for SNI.')+'</small>'+
    '<label>'+pi('Путь WebSocket','WebSocket path')+'<input name="ws_path" maxlength="128" placeholder="/ara"></label>'+
    '<label>'+pi('Сервис gRPC','gRPC service')+'<input name="grpc_service" maxlength="128" placeholder="ara.Transit"></label>'+
    '<label>'+pi('Сертификат центра сертификации на входном узле','Custom CA on ingress node')+'<input name="ca_path" placeholder="/etc/ssl/certs/ara-ca.pem"></label>'+
    '<label>'+pi('Доступ','Credentials')+'<select name="credential_mode"><option value="generate">'+pi('Создать автоматически','Generate automatically')+'</option><option value="manual">'+pi('Ввести вручную','Enter manually')+'</option></select></label>'+
    '<label><span class="credential-label"></span><input name="secret" type="password" autocomplete="new-password"></label></div></details>'+
    '<p class="form-status" role="status"></p><footer class="settings-actions">'+
    '<button type="button" class="secondary" onclick="this.form.parentElement.close()">'+pi('Отмена','Cancel')+'</button>'+
    '<button type="submit">'+pi('Сохранить профиль','Save profile')+'</button></footer></form>';
  const form=dialog.querySelector('form'),f=form.elements;
  fillNetworkChoices(f.node_id,nodes.map(n=>[n.id,[n.id,n.country].filter(Boolean).join(' · ')]));
  let localName='', localPort='', external=false;
  const site=realitySitePicker('',()=>pi('Сертификат должен соответствовать имени выходного узла.','Use a certificate for the exit server name.'),update);
  site.querySelector('small:last-child').hidden=true;
  form.querySelector('.transit-hint').before(site);
  transitChoices(form,'protocol',protocols.map(c=>[c.protocol,transitNames[c.protocol]||c.protocol]),fillVariants);
  function field(name,show,required=false){
    const input=f.namedItem(name);
    input.closest('label').hidden=!show;
    input.disabled=!show;
    input.required=show&&required;
  }
  function update(){
    const variant=f.variant.value, reality=['vision','reality'].includes(variant);
    const provider=reality?site.value:'';
    site.hidden=!reality;
    site.querySelector('small').hidden=!provider;
    f.reality_site.disabled=!provider;
    f.reality_site.value=provider;
    if(provider&&!external){localName=f.server_name.value;localPort=f.reality_handshake_port.value}
    if(provider){
      f.server_name.value=realitySites[provider];f.reality_handshake_port.value='443';
    }else if(external){
      f.server_name.value=localName;f.reality_handshake_port.value=localPort;
    }
    external=!!provider;
    f.server_name.readOnly=external;
    f.reality_handshake_port.readOnly=external;
    field('ws_path',variant==='ws');
    field('grpc_service',variant==='grpc');
    field('ca_path',!reality);
    field('reality_handshake_port',reality,true);
    if(external)f.reality_handshake_port.closest('label').hidden=true;
    field('secret',f.credential_mode.value==='manual',true);
    if(f.secret.disabled)f.secret.value='';
    form.querySelector('.credential-label').textContent=f.protocol.value==='vless'?'UUID':pi('Пароль','Password');
    const hint=external?pi('Внешний сайт должен быть доступен с выходного узла по HTTPS. Ключи REALITY создаются автоматически.','The exit must reach this site over HTTPS. REALITY keys are generated automatically.'):
      reality?pi('Укажите отдельный порт TLS на выходном узле. ARA создаст пару ключей REALITY и короткий идентификатор.','Use your own TLS service with this name on a different exit port. ARA generates the REALITY keys and short ID.'):
      variant==='udp'?pi('Hysteria2 использует UDP между узлами. Его можно сочетать с резервным TCP-профилем.','Hysteria2 uses UDP between nodes. You can combine it with a TCP backup.'):
      variant==='ws'?pi('WebSocket работает поверх HTTPS. Путь по умолчанию /ara.','WebSocket uses HTTPS. The default path is /ara.'):
      variant==='grpc'?pi('gRPC использует HTTP/2. Сервис по умолчанию ara.Transit.','gRPC uses HTTP/2. The default service is ara.Transit.'):
      pi('Подходит для обычной связи по TCP. Имя сервера должно совпадать с сертификатом выхода.','For a standard TCP link, use the hostname on the exit certificate.');
    form.querySelector('.transit-hint').textContent=hint;
  }
  function fillVariants(){
    transitChoices(form,'variant',transitVariants(protocols.find(c=>c.protocol===f.protocol.value)),update);
    f.secret.value='';
    update();
  }
  function fillSNI(){
    const n=nodes.find(item=>item.id===f.node_id.value);
    const host=(n?.ingress_addr||'').replace(/:\d+$/,'');
    localName=n?.ingress_sni||(/^[a-zA-Z0-9.-]+$/.test(host)&&/[a-zA-Z]/.test(host)?host:'');
    if(!external)f.server_name.value=localName;
    site.refresh();
  }
  f.node_id.onchange=fillSNI;
  f.credential_mode.onchange=update;
  form.onsubmit=addProfile;
  dialog.onclose=()=>{form.reset();site.value='';external=false;f.secret.value='';fillVariants();fillSNI()};
  fillVariants();fillSNI();
}
function transitRequest(data){
  const {variant,credential_mode,...body}=data;
  body.generate_secret=credential_mode==='generate';
  if(body.generate_secret)delete body.secret;
  const reality=variant==='vision'||variant==='reality';
  body.security=reality?'reality':'tls';
  if(variant!=='udp')body.stream=reality?'tcp':variant;
  if(reality){
    body.reality_handshake_port=Number(body.reality_handshake_port);
    if(variant==='vision')body.flow='xtls-rprx-vision';
  }
  return body;
}
async function addProfile(event){
  await submitSettings(event,'/api/v1/transit-profiles',transitRequest,()=>{
    panelMessage(pi('Профиль сохранён. Проверьте конфигурации на обоих узлах перед переключением.','Profile saved. Check both node configurations before switching.'));
  });
}

// An observed, tested adapter is different from a saved plan. A quick pin
// asks the server to check freshness again before applying the selection.
let transitObservations=new Map();
function updateTransitStatus(nodes){
  transitObservations=new Map((nodes||[]).filter(n=>n.transit?.link_id).map(n=>[n.transit.link_id,n]));
  for(const [id,editor] of linkEditors){
    const row=document.getElementById('transit-live-'+id);
    if(row)row.innerHTML=liveTransitHTML(editor);
  }
}
function transitObservation(link){
  const n=transitObservations.get(link.id);
  return n&&n.id===link.exit_id?n.transit:null;
}
function linkOrder(link){
  return link.profile_ids?.slice()||(link.profile_id?[link.profile_id]:[]);
}
function transitOptionName(options,id){
  const p=options.find(p=>p.id===id);
  return p?transportLabel(p)+' · '+id.slice(-8):pi('Профиль недоступен','Profile unavailable')+' · '+id.slice(-8);
}
function liveTransitHTML({link,options}){
  const t=transitObservation(link);
  if(!t)return '';
  const ids=linkOrder(link), rows=ids.map(id=>{
    const a=t.adapters?.find(a=>a.profile_id===id);
    const ok=a?.state==='healthy', active=t.active===id;
    const label=transitOptionName(options,id);
    const canPin=ok&&(link.auto||link.profile_id!==id)&&options.some(p=>p.id===id);
    const health=ok?(a.probe_ms==null?pi('Доступен','Healthy'):Math.round(a.probe_ms)+' '+pi('мс','ms')):
      (!a?pi('Ожидается проверка','Awaiting probe'):pi('Нет связи','Unavailable'));
    return '<div class="transit-live-row"><span>'+esc(label)+'</span>'+
      '<small class="pill '+(ok?'ok':'warn')+'">'+esc(health)+'</small>'+
      (active?'<small>'+pi('Используется','In use')+'</small>':'')+
      (canPin?'<button type="button" class="secondary" data-link="'+esc(link.id)+'" data-profile="'+esc(id)+'" onclick="pinTransport(this)">'+
        (active?pi('Закрепить','Pin'):pi('Переключить','Switch'))+'</button>':'')+'</div>';
  });
  const msg=t.reason==='invalid_config'?pi('Список транспортов расходится с настройками Edge. Проверьте развёртывание.','The list differs from the Edge deployment. Check staged adapters.'):
    t.reason==='stale'?pi('Нет свежих проверок.','Probes have expired.'):
    t.reason==='failover'?pi('Работает резервный транспорт.','Using a backup transport.'):
    t.reason==='recovering'?pi('Проверяем восстановление основного транспорта.','Checking primary recovery.'):'';
  return (msg?'<small>'+msg+'</small>':'')+rows.join('');
}
async function pinTransport(button){
  const {link,profile}=button.dataset;
  button.disabled=true;
  try{
    await api('POST','/api/v1/links/set-profile',{link_id:link,profile_id:profile,require_ready:true});
    await loadAll();
    panelMessage(pi('Включён ручной выбор. Edge проверит транспорт для новых соединений.','Manual selection saved. Edge will check the transport for new connections.'));
  }catch(err){panelError(err)}
  finally{button.disabled=false}
}

// Both dialogs use the same ordered list. No adapter port is ever editable.
function transportPicker(root,options,link={}){
  const ids=linkOrder(link);
  const observed=transitObservation(link);
  const allowed=observed?.approved_profile_ids||observed?.adapters?.map(a=>a.profile_id);
  let auto=!!link.auto;
  root.classList.add('transport-picker');
  function draw(){
    const choices=options.filter(p=>!ids.includes(p.id));
    const whenEmpty=pi('По умолчанию используется VLESS или внешний туннель.','Default VLESS or external tunnel.');
    const note=!options.length?pi('Сначала создайте профиль для этого выхода в разделе «Транспорты между узлами».','Create a profile for this exit under node transports first.'):observed?pi('Можно выбрать только установленные каналы. Для проверки нового канала сначала добавьте его в резерв.','Choose adapters deployed on Edge. Add new ones as backups for a health check first.'):
      pi('Новые варианты начнут работать после установки на обоих узлах.','New transports need to be deployed at both ends.');
    root.innerHTML='<strong>'+pi('Приоритет каналов','Transports in priority order')+'</strong>'+
      (ids.length?'<ol>'+ids.map((id,i)=>{
        const title=transitOptionName(options,id);
        const control=(action,symbol,text,disabled)=>'<button type="button" class="secondary" data-action="'+action+'" data-pos="'+i+'" aria-label="'+esc(text+' '+title)+'" '+(disabled?'disabled':'')+'>'+symbol+'</button>';
        return '<li><span><small>'+esc(i===0?pi('Основной','Primary'):pi('Резерв ','Backup ')+i)+'</small>'+esc(title)+'</span>'+
          control('up','↑',pi('Выше','Move up'),i===0)+control('down','↓',pi('Ниже','Move down'),i===ids.length-1)+
          control('remove','×',pi('Убрать','Remove'),ids.length===1&&(!!observed||link.transport==='udp'))+'</li>';
      }).join('')+'</ol>':'<p>'+whenEmpty+'</p>')+
      (choices.length&&ids.length<8?'<div class="transport-add"><small>'+(ids.length?pi('Добавить резервный канал','Add backup'):pi('Выбрать основной канал','Choose primary'))+'</small>'+
      choices.map(p=>{
        const disabled=allowed&&!allowed.includes(p.id);
        return '<button type="button" class="secondary" data-append="'+esc(p.id)+'" '+(disabled?'disabled':'')+'><span>'+esc(transportLabel(p))+'</span><small>'+
          esc(p.id.slice(-8))+(disabled?pi(' · не установлен',' · not deployed'):'')+'</small></button>';
      }).join('')+'</div>':'')+
      (ids.length>1?'<label class="transport-auto"><input type="checkbox" '+(auto?'checked':'')+'>'+pi('Автопереключение при сбое','Switch automatically on failure')+'</label>'+
        '<p>'+pi('После восстановления связи узел вернётся к основному каналу. При ручном выборе используется только первый канал.','Auto returns to the primary after recovery. Manual mode uses only the first entry.')+'</p>':'')+
      '<p>'+note+'</p>';
    root.querySelectorAll('button[data-append]').forEach(button=>button.onclick=()=>{
      const id=button.dataset.append;
      if(ids.length>=8||ids.includes(id)||allowed&&!allowed.includes(id)||!choices.some(p=>p.id===id))return;
      ids.push(id);draw();
    });
    const toggle=root.querySelector('.transport-auto input');
    if(toggle)toggle.onchange=()=>{auto=toggle.checked};
    root.querySelectorAll('button[data-action]').forEach(button=>button.onclick=()=>{
      const i=Number(button.dataset.pos), action=button.dataset.action;
      const item=ids.splice(i,1)[0];
      if(action!=='remove')ids.splice(i+(action==='up'?-1:1),0,item);
      if(ids.length<2)auto=false;
      draw();
    });
  }
  draw();
  root.selection=()=>ids.length?{profile_ids:ids.slice(),auto}:null;
}
let linkEditors=new Map();
function renderLinks(links,profiles){
  linkEditors=new Map();
  if(!links.length)return '<p class="network-empty">'+pi('Для создания связи добавьте входной и выходной узлы.','No links yet. Add two nodes to connect ingress to exit.')+'</p>';
  return '<ul class="network-links">'+links.map(link=>{
    const options=profiles.filter(p=>p.node_id===link.exit_id&&!p.revoked_at);
    const path=link.edge_id+' → '+link.exit_id, ids=linkOrder(link);
    const label=ids.length?transitOptionName(options,ids[0]):pi('Стандартный профиль','Default profile');
    const editor={path,link,options};
    linkEditors.set(link.id,editor);
    const backups=ids.slice(1).map(id=>'<small>'+esc(transitOptionName(options,id))+'</small>').join('');
    return '<li class="network-link">'+
      '<div class="network-link-path"><strong>'+esc(path)+'</strong><small>'+pi('Приоритет выхода ','Exit priority ')+esc(link.priority)+'</small></div>'+
      '<div class="network-link-profile"><small>'+pi('Приоритет','Priority')+(ids.length>1?(link.auto?pi(' · Авто',' · Auto'):pi(' · Вручную',' · Manual')):'')+'</small><span>'+esc(label)+'</span>'+backups+'</div>'+
      (!link.revoked_at&&(options.length||ids.length)?'<button type="button" class="secondary network-link-edit" id="edit-link-'+esc(link.id)+'" data-link="'+esc(link.id)+
        '" aria-label="'+esc(pi('Изменить профиль для ','Change profile for ')+path)+'" onclick="editLinkProfile(this)">'+pi('Изменить','Change')+'</button>':'')+
      '<div class="transit-live" id="transit-live-'+esc(link.id)+'">'+liveTransitHTML(editor)+'</div>'+
      (link.revoked_at?'':pairLinkRow(link))+'</li>';
  }).join('')+'</ul><p class="network-links-note">'+pi(
    'Кнопка «Переключить» выбирает проверенный транспорт вручную для новых соединений. Выход остаётся прежним.',
    'Switch pins a tested transport for new connections through the same exit.')+'</p>';
}
async function editLinkProfile(button){
  const editor=linkEditors.get(button.dataset.link);
  if(!editor)return;
  const {link,options,path}=editor;
  const content=document.createElement('div'), picker=document.createElement('div');
  const label=document.createElement('p');label.textContent=path;
  content.append(label,picker);
  transportPicker(picker,options,link);
  const result=await openAction(pi('Каналы связи','Link transports'),content,pi('Сохранить','Save'),async()=>{
    await api('POST','/api/v1/links/set-profile',{link_id:link.id,...(picker.selection()||{legacy:true})});
  });
  if(!result)return;
  await loadAll().catch(panelError);
  panelMessage(pi('Приоритеты сохранены. Активный канал отображается по результатам последней проверки входного узла.','Plan saved. The latest Edge probe shows the active transport.'));
  document.getElementById('edit-link-'+link.id)?.focus();
}
