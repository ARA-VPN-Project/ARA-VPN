// Pick once in the editor. Only the explicit provider ID is included
// in the reviewed plan. No external lookup, iframe or cross-origin fetch.
const realitySites=Object.freeze({google:'www.google.com',microsoft:'www.microsoft.com',apple:'www.apple.com'});
function realitySitePicker(current='',ownHint='',onChange){
  const area=document.createElement('div');
  area.className='ac-form transit-wide reality-site';
  const label=document.createElement('label');
  label.textContent=pi('Сайт для REALITY','REALITY handshake site');
  const select=document.createElement('select');
  select.setAttribute('aria-label',label.textContent);
  const own=pi('Свой TLS-сервис','Own TLS service');
  select.add(new Option(own,''));
  for(const [key,name] of Object.entries({google:'Google',microsoft:'Microsoft',apple:'Apple'})){
    select.add(new Option(name+' · '+realitySites[key],key));
  }
  label.append(select);
  const random=document.createElement('button');
  random.type='button';random.className='secondary';
  random.textContent=pi('Выбрать случайно','Pick randomly');
  const target=document.createElement('small');target.setAttribute('aria-live','polite');
  const hint=document.createElement('small');
  hint.textContent=pi('Случайный выбор делается один раз. После смены сайта обновите подписку на устройствах. Адрес входного узла останется прежним.',
    'Random selection happens once. Refresh subscriptions on devices after changing the site. The ingress address stays the same.');
  area.append(label,random,target,hint);
  function update(notify){
    const provider=select.value;
    target.textContent=provider?'SNI · '+realitySites[provider]+'  →  '+realitySites[provider]+':443':
      (typeof ownHint==='function'?ownHint():ownHint)||own;
    if(notify&&onChange)onChange(provider);
  }
  Object.defineProperty(area,'value',{get:()=>select.value,set:v=>{select.value=Object.hasOwn(realitySites,v)?v:'';update(false)}});
  area.refresh=()=>update(false);
  area.value=current;
  select.onchange=()=>update(true);
  random.onclick=()=>{
    const choices=Object.keys(realitySites).filter(k=>k!==select.value);
    select.value=choices[Math.floor(Math.random()*choices.length)];
    update(true);
  };
  return area;
}
