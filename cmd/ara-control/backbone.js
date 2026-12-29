// An installed pair operates independently of the browser and the panel.
// A staged plan and a confirmed live route are deliberately shown separately.
let pairByLink=new Map(), pairReadFailed=false;
const pairDialog=document.getElementById('pair-editor');
const pairName=k=>k==='ipip'?'IPIP':k==='gre'?'GRE':'—';
const pairMS=v=>Number.isFinite(v)?v.toLocaleString(LANG,{maximumFractionDigits:2})+pi(' мс',' ms'):'—';
const pairRoute=s=>s.route==='direct'?pi('Обычные каналы','Standard transports'):
  s.route==='unavailable'?pi('Нет доступных путей','No usable path'):
  s.route==='stale'?pi('Нет свежих данных','Report expired'):
  'WireGuard · '+pairName(s.route);
function pairHealth(p){
  const labels={healthy:pi('Готов','Ready'),suspect:pi('Нет ответа','No reply'),down:pi('Недоступен','Down'),
    recovering:pi('Проверка','Recovering'),stale:pi('Нет данных','Stale')};
  const delay=p.recovery_seconds>0?' · '+p.recovery_seconds+pi(' с',' s'):'';
  return '<span class="ac-chip '+(p.state==='healthy'?'on':p.state==='down'?'bad':'')+'">'+
    esc((labels[p.state]||'—')+delay+' · '+pairMS(p.rtt_ms))+'</span>';
}
function pairCardContent(linkID){
  const s=pairByLink.get(linkID);
  if(!s)return pairReadFailed?'<small>'+pi('Не удалось проверить сетевой резерв.','Emergency status is unavailable.')+'</small>':'';
  const lines=s.paths.map(p=>'<div class="ac-footer"><span>'+(s.route===p.kind?'✓ ':'')+'WireGuard · '+pairName(p.kind)+
    (p.kind===s.preferred&&s.paths.length>1?' · '+pi('первый','first'):'')+'</span>'+pairHealth(p)+'</div>').join('');
  let note='';
  if(s.route==='stale')note=pi('Проверьте службу на входном узле.','Check the service on the ingress node.');
  else if(s.route==='direct'&&!s.peer_confirmed&&s.transport_health==='healthy')note=pi('Обычная связь работает. Проверьте резервные пути.','Standard transports are working. Check the standby paths.');
  else if(s.route!=='unavailable'&&!s.peer_confirmed)note=pi('Ждём подтверждения маршрута от второго узла.','Waiting for the peer to confirm the route.');
  else if(s.direct_health==='quic_recovering')note=pi('Прямой QUIC отвечает. До повторной пробы ','Direct QUIC is responding. Retrying in ')+s.return_seconds+pi(' с',' s')+' · '+pairMS(s.direct_rtt_ms);
  else if(s.direct_health==='ports_changed')note=pi('Изменились порты связи. Обновите план в разделе «Сеть».','Service ports have changed. Review the plan in Network.');
  else if(s.direct_health==='network_down')note=pi('Обычные каналы пока не отвечают. Проверки продолжаются.','No response on the standard path yet. Checks will continue.');
  else if(s.route==='unavailable')note=pi('Для этой связи нет доступного резерва. Проверки продолжаются.','No standby is available for this link. Checks will continue.');
  else if(s.direct_health==='tcp_recovering')note=pi('Прямой TCP отвечает. До повторной пробы ','Direct TCP is responding. Retrying in ')+s.return_seconds+pi(' с',' s')+' · '+pairMS(s.direct_rtt_ms);
  else if(s.direct_health==='tcp_down')note=pi('Прямой TCP не отвечает.','Direct TCP is unreachable.');
  else if(s.direct_health==='unknown'&&s.mode==='auto')note=s.emergency?pi('Прямой путь можно проверить вручную.','You can retry the direct path manually.'):pi('Нет свежих проверок обычных каналов.','No fresh transport probes.');
  const health={healthy:pi('Канал ARA проверен','ARA transport verified'),checking:pi('Проверяем канал ARA','Checking ARA transport'),
    down:pi('Нет рабочего канала ARA','No working ARA transport'),unknown:pi('Нет свежих проб ARA','No fresh ARA probes'),
    ports_changed:pi('Порты изменились','Ports have changed')}[s.transport_health];
  return '<div class="pair-summary"><div class="ac-footer"><b>'+pi('Маршрут','Route')+'</b><span>'+esc(pairRoute(s))+'</span></div>'+
    (health&&s.route!=='stale'?'<div class="ac-footer"><small>'+esc(health)+'</small></div>':'')+
    lines+(note?'<small>'+esc(note)+'</small>':'')+'</div>';
}
function pairDiagnostics(s){
  if(!s||s.route==='stale')return pi('Нет свежих данных.','No fresh report.');
  const up=v=>v?pi('поднят','up'):pi('выключен','down');
  return s.paths.map(p=>'<p><b>'+pairName(p.kind)+'</b> '+up(p.outer_up)+' · WireGuard '+up(p.wg_up)+' · '+
    (p.handshake?pi('есть обмен ключами','recent handshake'):pi('нет обмена ключами','no recent handshake'))+
    (p.mtu?' · MTU '+esc(p.mtu):'')+'</p>').join('')+
    '<p>'+pi('Только успешный ответ внутри туннеля подтверждает готовность пути.','A path is ready only after a round trip inside the tunnel.')+'</p>';
}
// A fresh node-level ping can coexist with a missing adapter report. Merge
// by exit ID, showing the missing measurements without counting a node twice.
function withConfiguredExits(nodes){
  const byID=new Map(nodes.map(n=>[n.id,{...n}]));
  for(const [id,editor] of linkEditors){
    const link=editor.link;
    if(link.revoked_at||accessState.edge&&link.edge_id!==accessState.edge)continue;
    if(!linkOrder(link).length&&!pairByLink.has(id))continue;
    const n=byID.get(link.exit_id)||{id:link.exit_id,state:'stale',role:'foreign'};
    if(n.transit?.link_id===id)continue;
    (n.pendingLinks??=[]).push(editor);
    byID.set(n.id,n);
  }
  return [...byID.values()];
}
function pendingLinkRows({link,options}){
  return '<small>'+pi('Ожидаем свежие пробы протоколов.','Waiting for fresh transport probes.')+'</small>'+
    linkOrder(link).map(pid=>'<div class="ac-footer"><span>'+esc(transitOptionName(options,pid))+'</span><span>—</span></div>').join('')+
    pairCardContent(link.id);
}
function pairLinkBrief(link){
  const s=pairByLink.get(link.id);
  if(pairReadFailed)return pi('Состояние недоступно','Status unavailable');
  if(!s)return pi('Не настроен','Not configured');
  return esc(pairRoute(s))+' · '+s.paths.map(p=>pairName(p.kind)+' '+esc(pairMS(p.rtt_ms))).join(' · ');
}
function pairLinkRow(link){
  return '<div class="pair-row"><div><b>'+pi('Аварийный резерв','Emergency paths')+'</b><small id="pair-status-'+esc(link.id)+'">'+
    pairLinkBrief(link)+'</small></div><button type="button" class="secondary" data-link="'+esc(link.id)+
    '" onclick="openPairEditor(this.dataset.link)" aria-label="'+esc(pi('Настроить резерв для ','Configure standby for ')+link.exit_id)+'">'+
    pi('Настроить','Configure')+'</button></div>';
}
function updatePairStatus(result){
  pairReadFailed=!result;
  if(result)pairByLink=new Map((result.pairs||[]).map(s=>[s.link_id,s]));
  else for(const [id,s] of pairByLink){
    pairByLink.set(id,{...s,route:'stale',peer_confirmed:false,transport_health:'unknown',paths:s.paths.map(p=>({...p,state:'stale',rtt_ms:null,recovery_seconds:0}))});
  }
  for(const [id,{link}] of linkEditors){
    const row=document.getElementById('pair-status-'+id);
    if(row)row.innerHTML=pairLinkBrief(link);
  }
  if(pairDialog.open){
    const box=pairDialog.querySelector('[data-pair-live]');
    const s=pairByLink.get(pairDialog.dataset.link);
    if(box){
      box.innerHTML=pairCardContent(pairDialog.dataset.link);
      const form=box.closest('form');
      form.querySelector('[data-path-details]').innerHTML=pairDiagnostics(s);
      const submit=form.querySelector('button[type=submit]');
      if(!form.dataset.waiting)submit.disabled=!s||s.hash!==form.dataset.plan||s.route==='stale';
      if(s&&s.hash!==form.dataset.plan)form.querySelector('[role=status]').textContent=pi('План изменён. Откройте настройки заново.','The plan has changed. Reopen these settings.');
      if(form.elements.retry){
        form.elements.retry.closest('label').hidden=!s?.emergency||form.elements.mode.value!=='auto';
        if(!s?.emergency)form.elements.retry.checked=false;
      }
    }
    const watch=pairDialog.querySelector('[data-pair-watch]');
    if(watch&&s&&s.hash===watch.dataset.pairWatch&&s.route!=='stale')showPairSettings(s);
  }
}
function pairHeader(title,desc){
  const path=linkEditors.get(pairDialog.dataset.link)?.path||'';
  return '<header><div class="pair-crumb">'+esc(path)+'</div><h2 id="pair-title">'+title+'</h2><p>'+desc+'</p></header>';
}
function pairButton(label,action){
  return '<button class="secondary" type="button" data-pair="'+action+'">'+label+'</button>';
}
function pairAction(what,handler){pairDialog.querySelector('[data-pair="'+what+'"]').onclick=handler}
function pairOptions(choices,selected){
  return choices.map(([value,label])=>'<option value="'+esc(value)+'"'+(selected===value?' selected':'')+'>'+esc(label)+'</option>').join('');
}
function pairModes(selected,automatic){
  const choices=[['direct',pi('Только обычные каналы','Standard transports only')],['emergency',pi('Только резерв','Emergency paths only')]];
  if(automatic)choices.unshift(['auto',pi('Автоматически','Automatic')]);
  return pairOptions(choices,selected);
}
function showPairPage(content){
  pairDialog.innerHTML=content;
  pairDialog.scrollTop=0;
  if(!pairDialog.open)pairDialog.showModal();
  pairAction('close',()=>pairDialog.close());
}
function openPairEditor(id){
  if(pairReadFailed){panelMessage(pi('Состояние резерва недоступно. Обновите страницу.','Emergency status is unavailable. Refresh the page.'),true);return}
  if(!linkEditors.has(id)){panelMessage(pi('Обновите список связей.','Refresh links first.'),true);return}
  pairDialog.dataset.link=id;
  const s=pairByLink.get(id);
  if(s)showPairSettings(s);else pairWizard();
}
function showPairSettings(s){
  const stale=s.route==='stale', id=s.link_id;
  const primary=s.paths.map(p=>[p.kind,'WireGuard · '+pairName(p.kind)]);
  showPairPage('<form class="settings-form">'+pairHeader(pi('Аварийный резерв','Emergency paths'),
    pi('При переключении возможен короткий разрыв связи. Подписки и протоколы сохранятся.','A route change may interrupt current connections. Subscriptions and transport profiles stay intact.'))+
    '<div class="pair-wide pair-box" data-pair-live>'+pairCardContent(id)+'</div>'+
    '<details class="pair-wide"><summary>'+pi('Состояние интерфейсов и MTU','Interfaces and MTU')+'</summary><div data-path-details class="pair-caption">'+pairDiagnostics(s)+'</div></details>'+
    '<label>'+pi('Режим работы','Operating mode')+'<select name="mode">'+pairModes(s.mode,s.auto_available)+'</select></label>'+
    '<label>'+pi('Первый резервный путь','First emergency path')+'<select name="primary">'+pairOptions(primary,s.preferred)+'</select></label>'+
    '<p class="pair-wide pair-caption" data-explain></p>'+
    (s.auto_available?'<label class="pair-check" hidden><input type="checkbox" name="retry"><span>'+pi('Попробовать обычные каналы сейчас','Retry standard transports now')+'</span></label>':'')+
    '<div class="pair-wide pair-caption">'+pi('Пара ','Pair ')+esc(s.name)+
      ' · '+(s.rescue_ssh?pi('Частный SSH разрешён','Private SSH allowed'):pi('Частный SSH выключен','Private SSH off'))+'</div>'+
    (s.rescue_ssh&&s.ssh_peers?'<div class="pair-wide pair-caption pair-ssh"><b>'+pi('SSH с входного узла','SSH from ingress')+'</b>'+
      s.paths.filter(p=>s.ssh_peers[p.kind]).map(p=>'<span>'+pairName(p.kind)+' <code>'+esc(s.ssh_peers[p.kind])+'</code></span>').join('')+'</div>':'')+
    '<div class="pair-wide pair-message" role="status"></div><div class="settings-actions pair-wide">'+
    pairButton(pi('Закрыть','Close'),'close')+pairButton(pi('Параметры пары','Pair setup'),'plan')+
    '<button type="submit"'+(stale?' disabled':'')+'>'+pi('Применить','Apply')+'</button></div></form>');
  pairAction('plan',()=>pairWizard(s));
  const form=pairDialog.querySelector('form'), f=form.elements, msg=form.querySelector('[role=status]');
  form.dataset.plan=s.hash;
  f.primary.disabled=primary.length===1;
  f.mode.onchange=()=>{
    if(f.retry){f.retry.closest('label').hidden=!pairByLink.get(id)?.emergency||f.mode.value!=='auto';f.retry.checked=false}
    form.querySelector('[data-explain]').textContent=pairModeHelp(f.mode.value);
  };
  f.mode.onchange();
  form.onsubmit=async event=>{
    event.preventDefault();
    const submit=form.querySelector('button[type=submit]');
    submit.disabled=true;
    form.dataset.waiting='1';
    msg.textContent=pi('Ждём ответ службы…','Waiting for local service…');
    try{
      const changed=await api('POST','/api/v1/links/backbone-mode',{name:s.name,link_id:id,hash:s.hash,mode:f.mode.value,
        preferred:f.primary.value,retry_direct:!!f.retry?.checked});
      pairByLink.set(id,changed);
      if(form.isConnected){
        showPairSettings(changed);
        pairDialog.querySelector('[role=status]').textContent=pi('Входной узел принял настройку.','Ingress accepted the change.');
      }
      void refreshExits();
    }catch(error){msg.textContent=panelErrorText(error)}
    finally{
      delete form.dataset.waiting;
      const live=pairByLink.get(id);
      submit.disabled=!live||live.hash!==s.hash||live.route==='stale';
    }
  };
}
function pairModeHelp(mode){
  if(mode==='direct')return pi('Резерв остаётся на проверке. Трафик идёт только по обычным каналам.','Keep testing the standby paths. Traffic uses only standard transports.');
  if(mode==='emergency')return pi('Трафик выбранных портов сразу перейдёт в WireGuard. Если оба пути недоступны, соединение с этим выходом прервётся.','Use WireGuard immediately for the selected ports. If all emergency paths fail, this exit becomes unreachable.');
  return pi('Резерв включится, если все разрешённые каналы недоступны 15 секунд. После 3 минут стабильной связи начнётся проверка возврата.','Standard transports come first. After all eligible paths fail for 15 s, the reserve takes over. Return after 3 min of stability.');
}

function pairCopyBox(title,tag){
  return '<div class="pair-command"><b>'+esc(title)+'</b><button type="button" class="secondary" data-copy="'+tag+'">'+pi('Копировать','Copy')+'</button>'+
    '<code tabindex="0" data-command="'+tag+'"></code></div>';
}
function setPairCommand(tag,value){
  const area=pairDialog.querySelector('[data-command="'+tag+'"]');
  const btn=pairDialog.querySelector('[data-copy="'+tag+'"]');
  area.textContent=value;
  btn.disabled=!value;
  btn.onclick=async()=>{
    try{
      await navigator.clipboard.writeText(area.textContent);
      btn.textContent=pi('Готово','Copied');
      setTimeout(()=>{btn.textContent=pi('Копировать','Copy')},1500);
    }catch{
      const selection=window.getSelection();
      selection.selectAllChildren(area);
      btn.textContent=pi('Текст выделен','Text selected');
    }
  };
}
function pairQuote(s){return "'"+String(s).replaceAll("'","'\\''")+"'"}
function pairIP(id){
  const addr=availableNodes.find(n=>n.id===id)?.ingress_addr||'';
  return addr.match(/^(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?$/)?.[1]||'';
}
function pairBox(side,id,ip,key){
  const title=(side==='edge'?pi('Вход','Ingress'):pi('Выход','Exit'))+' · '+id;
  return '<div class="pair-box pair-side">'+pairCopyBox(title,side)+
    '<label>'+pi('Внешний IPv4','Public IPv4')+'<input autocomplete="off" name="'+side+'" required value="'+esc(ip)+'" placeholder="'+(side==='edge'?'192.0.2.10':'192.0.2.20')+'" maxlength="15" inputmode="decimal"></label>'+
    '<label>'+pi('Открытый ключ WireGuard','WireGuard public key')+
    '<input autocomplete="off" autocorrect="off" autocapitalize="off" spellcheck="false" name="'+side+'_key" maxlength="44" value="'+esc(key)+'" placeholder="public_key" required></label></div>';
}
function pairWizard(previous,initial){
  const id=pairDialog.dataset.link;
  const {link,options}=linkEditors.get(id);
  const used=new Set([...pairByLink.values()].map(s=>s.slot));
  let slot=1;
  while(slot<500&&used.has(slot))slot++;
  if(previous?.slot)slot=previous.slot;
  const guess='r'+id.toLowerCase().replace(/[^a-z0-9]/g,'').slice(-6);
  const draft=initial||{version:1,link_id:id,name:previous?.name||guess,slot,mode:previous?.mode||'auto',
    edge:{ipv4:pairIP(link.edge_id)},exit:{ipv4:pairIP(link.exit_id)},
    paths:previous?.paths.map(p=>p.kind)||['ipip','gre'],rescue_ssh:previous?.rescue_ssh||false,
    tcp:previous?.tcp||[],udp:previous?.udp||[],subnet:previous?.subnet||('10.217.'+Math.floor((slot-1)/16)+'.'+((slot-1)%16*16)+'/28'),
    wg_port:previous?.wg_port||51820+(slot-1)*4,mtu:previous?.mtu||0};
  const ranked=draft.paths.join(',');
  const choices=[['ipip,gre','IPIP → GRE'],['gre,ipip','GRE → IPIP'],['ipip',pi('Только IPIP','IPIP only')],['gre',pi('Только GRE','GRE only')]];
  const profiles=linkOrder(link).sort().map(pid=>options.find(p=>p.id===pid));
  const known=profiles.length&&profiles.every(p=>p&&['tcp','udp'].includes(p.transport));
  const live=transitObservation(link);
  const deployed=known&&live&&live.reason!=='stale'&&live.reason!=='invalid_config'&&
    profiles.map(p=>live.adapters?.find(a=>a.profile_id===p.id&&a.network===p.transport&&a.state!=='stale'&&
      Number.isInteger(a.service_port)&&a.service_port>=1&&a.service_port<=65535));
  const canFill=deployed&&deployed.every(Boolean);
  if(canFill&&!initial){
    for(const net of ['tcp','udp']){
      draft[net]=deployed.filter(a=>a.network===net).map(a=>a.service_port).sort((a,b)=>a-b);
    }
  }
  showPairPage('<form autocomplete="off" class="settings-form">'+
    pairHeader(pi('Подготовка резерва','Set up emergency paths'),pi('Оба узла должны быть доступны при установке. Дальше служба переключает маршрут сама, даже если SSH и панель недоступны.','Both hosts must be reachable during setup. Once installed, the controller can switch paths even when SSH and the panel are offline.'))+
    '<div class="pair-steps pair-wide"><span>'+pi('1. Узлы','1. Hosts')+'</span><span>'+pi('2. Маршрут','2. Route')+'</span><span>'+pi('3. Проверка','3. Review')+'</span></div>'+
    '<fieldset class="pair-fields pair-wide" data-page="hosts">'+
      '<label>'+pi('Имя пары','Pair name')+'<input name="pair_name" maxlength="8" required pattern="[a-z][a-z0-9]{0,7}" value="'+esc(draft.name)+'" '+(previous?'readonly':'')+'></label>'+
      '<p class="pair-caption">'+pi('До 8 латинских букв и цифр. Начните со строчной буквы. На обоих узлах используйте это имя.','Up to 8 lowercase letters and digits, starting with a letter. Use the same name on both hosts.')+'</p>'+
      '<details class="pair-wide"><summary>'+pi('Что нужно на обоих серверах','Requirements on both hosts')+'</summary>'+
        '<p class="pair-caption">'+pi('Linux с systemd, пакеты ara-engine, iproute2, wireguard-tools и nftables. Проверьте поддержку туннелей в ядре и правила сетевого экрана.','Linux with systemd, ara-engine, iproute2, wireguard-tools and nftables. Check kernel tunnel support and firewall rules.')+'</p></details>'+
      '<p class="pair-wide pair-caption">'+pi('Выполните каждую команду на своём узле. Вставьте только открытые ключи. Закрытые ключи остаются на серверах.','Run each command on the named host. Paste only public keys. Private keys stay on their hosts.')+'</p>'+
      pairBox('edge',link.edge_id,draft.edge.ipv4,draft.edge.public_key)+pairBox('exit',link.exit_id,draft.exit.ipv4,draft.exit.public_key)+
      '<p class="pair-wide pair-caption">'+pi('Нужны IPv4 на сетевых интерфейсах обоих серверов и разрешённые между ними IP-протоколы 4 и 47 для двух путей.','Use IPv4 addresses assigned directly to the hosts. Both paths require IP protocols 4 and 47 between them.')+'</p>'+
    '</fieldset>'+
    '<fieldset class="pair-fields pair-wide" data-page="routes" hidden disabled>'+
      '<label>'+pi('Режим работы','Operating mode')+'<select name="mode">'+pairModes(draft.mode,true)+'</select></label>'+
      '<label>'+pi('Резервные пути по порядку','Emergency path priority')+'<select name="paths">'+pairOptions(choices,ranked)+'</select></label>'+
      '<p class="pair-caption pair-wide" data-explain></p>'+
      '<section class="pair-wide pair-box pair-ports"><strong>'+pi('Порты выхода','Exit ports')+'</strong>'+
        '<p class="pair-caption">'+pi('Укажите порты, на которых выход принимает каналы этого входного узла. Несколько номеров разделите запятыми.','Enter the exit listener ports dedicated to this link. Separate multiple ports with commas.')+'</p>'+
        (canFill?'<small data-port-names>'+pi('Порты из отчёта Edge','Ports reported by Edge')+' · '+
          deployed.map((a,i)=>esc(transitNames[profiles[i].protocol]||profiles[i].protocol)+' '+a.service_port).join(' · ')+'</small>':
        known?'<div class="pair-fill"><label>'+pi('Первый порт из плана установки','First staged port')+'<input type="number" min="1" max="65535" name="base" placeholder="20441"></label>'+
          pairButton(pi('Заполнить по профилям','Fill from profiles'),'fill')+'</div><small data-port-names></small>':'')+
        '<label>TCP<input name="tcp" inputmode="text" value="'+esc((draft.tcp||[]).join(', '))+'" placeholder="20441, 20443" maxlength="112"></label>'+
        '<label>UDP<input name="udp" inputmode="text" value="'+esc((draft.udp||[]).join(', '))+'" placeholder="20442" maxlength="112"></label></section>'+
      '<label class="pair-check"><input type="checkbox" name="ssh" '+(draft.rescue_ssh?'checked':'')+'><span>'+pi('SSH по частным адресам','Allow SSH over private addresses')+
        '<small>'+pi('Только с входного узла на выходной через WireGuard. Проверьте sshd и сетевой экран. Публичный SSH останется как есть.','Only from ingress to exit through WireGuard. Check sshd and firewall settings. Public SSH is unchanged.')+'</small></span></label>'+
      '<details class="pair-wide pair-advanced"><summary>'+pi('Подсеть, порты WireGuard и MTU','Subnet, WireGuard ports and MTU')+'</summary><div class="pair-fields">'+
        '<label>'+pi('Уникальный номер пары','Unique pair slot')+'<input type="number" name="slot" min="1" max="500" required value="'+esc(draft.slot)+'"></label>'+
        '<label>'+pi('Свободная подсеть /28','Unused /28 subnet')+'<input name="subnet" required value="'+esc(draft.subnet)+'"></label>'+
        '<label>'+pi('Начало диапазона WireGuard','First WireGuard port')+'<input type="number" name="wg" min="1024" max="65533" required value="'+esc(draft.wg_port)+'"></label>'+
        '<label>MTU<input type="number" min="1280" max="1408" name="mtu" value="'+esc(draft.mtu||'')+'" placeholder="'+pi('Автоматически','Automatic')+'"></label>'+
        '<small class="pair-wide">'+pi('Нужны три свободных номера подряд. Первые два используются внутри IPIP и GRE. Последний нужен для проверок.','Reserve three consecutive ports. The first two stay inside IPIP and GRE. The last is used for probes.')+'</small></div></details>'+
    '</fieldset>'+
    '<div role="status" class="pair-message pair-wide"></div><div class="settings-actions pair-wide">'+
      pairButton(pi('Закрыть','Close'),'close')+pairButton(pi('Назад','Back'),'back')+
      '<button type="submit"></button></div></form>');
  const form=pairDialog.querySelector('form'), f=form.elements, msg=form.querySelector('[role=status]');
  const back=form.querySelector('[data-pair=back]'), submit=form.querySelector('button[type=submit]');
  const fields=form.querySelectorAll('fieldset'), steps=form.querySelectorAll('.pair-steps span');
  let page=0;
  function show(n){
    page=n;
    msg.textContent='';
    fields.forEach((g,i)=>{g.hidden=g.disabled=i!==n});
    steps.forEach((g,i)=>g.classList.toggle('on',i===n));
    back.hidden=!previous&&n===0;
    submit.textContent=n===0?pi('Далее','Continue'):pi('Проверить план','Review plan');
    pairDialog.scrollTop=0;
  }
  back.onclick=()=>page===0?showPairSettings(previous):show(0);
  f.pair_name.oninput=()=>{
    for(const side of ['edge','exit']){
      setPairCommand(side,f.pair_name.validity.valid?'sudo ara-backbone keygen --name '+f.pair_name.value+' --side '+side:'');
    }
  };
  f.pair_name.oninput();
  f.mode.onchange=()=>{form.querySelector('[data-explain]').textContent=pairModeHelp(f.mode.value)};
  f.mode.onchange();
  if(known&&!canFill){
    pairAction('fill',()=>{
      const base=Number(f.base.value);
      if(!Number.isInteger(base)||base<1||base+profiles.length>65536){f.base.focus();return}
      const ports={tcp:[],udp:[]};
      const notes=profiles.map((p,i)=>{
        ports[p.transport].push(base+i);
        return (transitNames[p.protocol]||p.protocol)+' '+(base+i);
      });
      f.tcp.value=ports.tcp.join(', ');f.udp.value=ports.udp.join(', ');
      form.querySelector('[data-port-names]').textContent=notes.join(' · ')+' · '+pi('Сверьте с развёрнутыми портами.','Verify the deployed ports.');
    });
  }
  form.addEventListener('invalid',e=>{const box=e.target.closest('details');if(box)box.open=true},true);
  form.onsubmit=async event=>{
    event.preventDefault();
    msg.textContent='';
    if(!page){
      draft.name=f.pair_name.value;
      for(const side of ['edge','exit']){
        const key=f[side+'_key'].value.trim();
        if(!/^[a-zA-Z0-9+/]{43}=$/.test(key)){
          msg.textContent=pi('Проверьте открытый ключ WireGuard.','Check the WireGuard public key.');
          f[side+'_key'].focus();return;
        }
        draft[side]={ipv4:f[side].value.trim(),public_key:key};
      }
      show(1);return;
    }
    const parsePorts=value=>{
      if(!value.trim())return [];
      return value.split(',').map(p=>/^\d{1,5}$/.test(p.trim())?Number(p.trim()):0);
    };
    Object.assign(draft,{mode:f.mode.value,paths:f.paths.value.split(','),slot:Number(f.slot.value),subnet:f.subnet.value.trim(),
      wg_port:Number(f.wg.value),mtu:Number(f.mtu.value),rescue_ssh:f.ssh.checked,tcp:parsePorts(f.tcp.value),udp:parsePorts(f.udp.value)});
    submit.disabled=back.disabled=true;
    try{
      const result=await api('POST','/api/v1/links/backbone-plan',draft);
      if(pairDialog.open&&form.isConnected)showPairPlan(result,previous,draft);
    }catch(e){msg.textContent=panelErrorText(e)}
    finally{submit.disabled=back.disabled=false}
  };
  show(0);
}

function showPairPlan(result,previous,draft){
  const plan=result.plan,p=plan.config;
  const paths=p.paths.map(pairName).join(' → ');
  const svc=Object.entries(result.ssh_peers||{}).map(([k,addr])=>pairName(k)+' · '+addr);
  const review=(title,text)=>'<div class="ac-footer"><b>'+title+'</b><span>'+esc(text)+'</span></div>';
  const manualStatus=p.mode==='auto'&&!result.status_path;
  showPairPage('<div class="settings-form">'+
    pairHeader(pi('Проверьте план','Review the plan'),pi('Пара ещё не установлена. Проверьте адреса и выбранные порты перед запуском.','This plan has not been applied. Verify both addresses and the selected ports first.'))+
    '<div class="pair-steps pair-wide"><span>'+pi('1. Узлы','1. Hosts')+'</span><span>'+pi('2. Маршрут','2. Route')+'</span><span class="on">'+pi('3. Проверка','3. Review')+'</span></div>'+
    '<div class="pair-box pair-wide">'+review(pi('Пара','Pair'),p.name+' · '+p.edge.ipv4+' → '+p.exit.ipv4)+
    review(pi('Резерв','Standby'),paths)+review(pi('Режим','Mode'),{auto:pi('Автоматически','Automatic'),emergency:pi('Только резерв','Emergency only'),direct:pi('Обычные каналы','Standard only')}[p.mode])+
    review('TCP',(p.tcp||[]).join(', ')||'—')+review('UDP',(p.udp||[]).join(', ')||'—')+
    review(pi('Подсеть и таблица','Subnet and table'),p.subnet+' · '+plan.table)+
    (svc.length?review(pi('Частный SSH','Private SSH'),svc.join(' / ')):'')+
    '<details><summary>'+pi('Контрольная сумма плана','Plan checksum')+'</summary><code>'+esc(plan.hash)+'</code></details></div>'+
    (p.mode==='auto'&&!result.observed?'<p class="pair-wide pair-caption pair-warning">'+pi('Сначала примените обычные каналы на обоих узлах и дождитесь отчёта Edge. Автоматический режим без свежих проверок не запустится.','Deploy the standard transports on both hosts and wait for an Edge report. Automatic mode requires current probes.')+'</p>':'')+
    (p.mode==='auto'&&p.udp?.length?'<p class="pair-wide pair-caption">'+pi('Указывайте для UDP порты Hysteria2. Для возврата служба проверяет ответ QUIC без передачи данных клиента.','Use Hysteria2 ports for UDP. A direct QUIC probe tests recovery without sending client data.')+'</p>':'')+
    (manualStatus?'<label class="pair-wide">'+pi('Путь к файлу состояния Edge на входном узле','Edge status file on ingress')+'<input autocomplete="off" name="edge_status" placeholder="/run/ara/edge-status.json"></label>':'')+
    '<p class="pair-caption pair-wide">'+pi('Откройте обе консоли заранее. Запустите команды с разницей не больше 30 секунд. Служба проверит оба направления. При ошибке каждый узел вернётся к предыдущему плану.','Open both terminals first. Run the commands within 30 seconds of each other. Each host checks both directions and restores its previous plan if validation fails.')+'</p>'+
    '<div class="pair-wide pair-box">'+pairCopyBox(pi('На входном узле','On ingress'),'apply-edge')+pairCopyBox(pi('На выходном узле','On exit'),'apply-exit')+'</div>'+
    '<details class="pair-wide pair-advanced"><summary>'+pi('Проверка без установки и откат','Test without installing and roll back')+'</summary>'+
    '<div class="pair-fields"><p class="pair-wide pair-caption">'+pi('Пробу запускают до первой установки на обоих узлах. Она не меняет маршруты приложений. Для отката действующего плана выполните последние две команды на соответствующих узлах.','Before the first install, run the trial on both hosts. Application routing stays unchanged. To restore the previous plan, use the last two commands on the respective hosts.')+'</p>'+
    ['test','rollback'].map(op=>['edge','exit'].map(side=>pairCopyBox((op==='test'?pi('Проверка','Trial'):pi('Откат','Rollback'))+' · '+side,op+'-'+side)).join('')).join('')+'</div></details>'+
    '<p class="pair-caption pair-wide" data-pair-watch="'+esc(plan.hash)+'">'+pi('После установки здесь появятся состояние и задержка.','Status and latency will appear here after installation.')+'</p>'+
    '<div class="settings-actions pair-wide">'+pairButton(pi('Назад','Back'),'back')+pairButton(pi('Скачать план','Save plan'),'download')+
    '<button type="button" data-pair="close">'+pi('Закрыть','Close')+'</button></div></div>');
  const makeCommands=()=>{
    const file=result.status_path||pairDialog.querySelector('[name=edge_status]')?.value.trim();
    const prefix="printf '%s\\n' "+pairQuote(JSON.stringify(p))+' | sudo ara-backbone ';
    const fileOK=/^\/(var\/lib|opt|run)\/[a-zA-Z0-9_./-]+$/.test(file||'')&&!file.split('/').includes('..');
    for(const side of ['edge','exit']){
      const args=' --side '+side+' --hash '+pairQuote(plan.hash);
      const opts=side==='edge'?((fileOK?' --edge-status '+pairQuote(file):'')+(result.panel_user?' --panel-user '+pairQuote(result.panel_user):'')):'';
      setPairCommand('apply-'+side,manualStatus&&!fileOK?'':prefix+'apply --config -'+args+opts);
      setPairCommand('test-'+side,prefix+'test --config -'+args);
      setPairCommand('rollback-'+side,'sudo ara-backbone rollback --name '+pairQuote(p.name)+args);
    }
  };
  if(manualStatus)pairDialog.querySelector('[name=edge_status]').oninput=makeCommands;
  makeCommands();
  pairAction('back',()=>pairWizard(previous,draft));
  pairAction('download',()=>saveLocalJSON('ara-'+p.name+'.json',p));
}
pairDialog.addEventListener('close',()=>{pairDialog.replaceChildren();delete pairDialog.dataset.link});
