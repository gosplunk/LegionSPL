/* Local model selection only. Callers own draft state, validation and persistence. */
(()=>{'use strict';
let sequence=0;
const fallback='/brand/models/unknown.svg';
const searchText=value=>String(value??'').normalize('NFKC').toLocaleLowerCase();
const localImage=value=>/^\/(?:brand\/models\/[a-z0-9_-]+\.svg|assets\/legion\/identities\/(?:hardware|providers|models)\/[a-z0-9_.-]+\.(?:svg|png))$/.test(String(value??''))?String(value):fallback;
function mount(root,options={}){
 if(!(root instanceof HTMLElement))throw new TypeError('Model picker requires a root element.');
 const controller=new AbortController(),signal=controller.signal;
 const base=String(options.id||`legion-model-picker-${++sequence}`).replace(/[^a-zA-Z0-9_-]/g,'-');
 const inheritValue=String(options.inheritValue??'');
 let items=[],filtered=[],value=String(options.value??''),highlight='',destroyed=false;
 const make=(tag,cls,text)=>{const node=document.createElement(tag);if(cls)node.className=cls;if(text!==undefined)node.textContent=text;return node;};
 const frame=make('div','legion-model-picker'),label=make('label','lmp-label',options.label||'Search models…');
 const searchId=`${base}-search`,listId=`${base}-results`,countId=`${base}-count`;
 label.htmlFor=searchId;
 const field=make('div','lmp-search-field'),input=make('input','lmp-search');
 input.type='search';input.id=searchId;input.placeholder=options.placeholder||'Name, model ID, publisher or connection';input.autocomplete='off';
 input.setAttribute('role','combobox');input.setAttribute('aria-autocomplete','list');input.setAttribute('aria-expanded','true');input.setAttribute('aria-controls',listId);input.setAttribute('aria-describedby',countId);input.spellcheck=false;
 const clear=make('button','lmp-clear','Clear');clear.type='button';clear.setAttribute('aria-label','Clear model search');clear.hidden=true;
 field.append(input,clear);frame.append(label,field);
 let inherit;
 if(options.allowInherit){inherit=make('button','lmp-inherit');inherit.type='button';const icon=make('span','lmp-inherit-icon','↗');icon.setAttribute('aria-hidden','true');inherit.append(icon,make('span','',options.inheritLabel||'Use SPL Writer model'));inherit.addEventListener('click',()=>choose(inheritValue),{signal});frame.append(inherit);}
 const count=make('p','lmp-count');count.id=countId;count.setAttribute('role','status');count.setAttribute('aria-live','polite');count.setAttribute('aria-atomic','true');
 const list=make('div','lmp-results');list.id=listId;list.setAttribute('role','listbox');list.setAttribute('aria-label',options.resultsLabel||'Models by connection');
 const empty=make('p','lmp-empty','No models match this search.');empty.hidden=true;
 const announcement=make('span','lmp-announcement');announcement.setAttribute('role','status');announcement.setAttribute('aria-live','polite');announcement.setAttribute('aria-atomic','true');
 frame.append(count,list,empty,announcement);root.replaceChildren(frame);
 function display(item){return item.metadata?.display_name||item.model||'Unnamed model';}
 function description(item){return window.LegionVisualIdentity?.artifactLabel?.(item,items)||[item.model||'',item.connection?.display_name||item.connection?.id||'Connection unspecified'].filter(Boolean).join(' · ');}
 function setHighlighted(token,scroll=false){
  highlight=token;
  list.querySelectorAll('[role=option]').forEach(node=>node.classList.toggle('is-highlighted',node.dataset.token===highlight));
  const node=[...list.children].find(node=>node.dataset.token===highlight);
  if(node){input.setAttribute('aria-activedescendant',node.id);if(scroll)node.scrollIntoView({block:'nearest'});}else input.removeAttribute('aria-activedescendant');
 }
 function choose(token){
  if(destroyed)return;
  const item=items.find(item=>item.token===token);
  if(token!==inheritValue||!options.allowInherit){if(!item||item.disabled)return;}
  value=token;syncSelection();
  announcement.textContent=token===inheritValue&&options.allowInherit?`${options.inheritLabel||'Use SPL Writer model'} selected.`:`${display(item)} on ${item.connection?.display_name||item.connection?.id||'the configured connection'} selected.`;
  options.onChange?.(value);
 }
 function syncSelection(){
  list.querySelectorAll('[role=option]').forEach(node=>{const selected=node.dataset.token===value;node.setAttribute('aria-selected',String(selected));node.querySelector('.lmp-check').textContent=selected?'✓':'';});
  inherit?.setAttribute('aria-pressed',String(value===inheritValue));
 }
 function logo(item){
  const wrap=make('span','lmp-logo');wrap.setAttribute('aria-hidden','true');
  if(window.LegionVisualIdentity?.modelLogo)wrap.innerHTML=window.LegionVisualIdentity.modelLogo({...item.metadata,model_id:item.model});
  else{const img=make('img');img.src=localImage(item.metadata?.logo_path);img.alt='';img.width=40;img.height=40;wrap.append(img);}
  wrap.querySelectorAll('img').forEach(img=>{img.loading='lazy';});
  return wrap;
 }
 function render(){
  if(destroyed)return;
  const terms=searchText(input.value).trim().split(/\s+/).filter(Boolean);
  filtered=items.filter(item=>{const haystack=searchText([display(item),item.model,item.metadata?.publisher,item.metadata?.family,item.connection?.display_name,item.connection?.id].filter(Boolean).join(' '));return terms.every(term=>haystack.includes(term));});
  clear.hidden=!input.value;list.replaceChildren();
  filtered.forEach((item,index)=>{
   const row=make('div','lmp-option');row.id=`${base}-option-${index}`;row.dataset.token=item.token;row.setAttribute('role','option');row.setAttribute('aria-selected',String(item.token===value));row.setAttribute('aria-disabled',String(!!item.disabled));
   row.title=`Exact model ID: ${item.model||''} · Connection: ${item.connection?.display_name||item.connection?.id||'Unspecified'} (${item.connection?.id||''})`;
   row.setAttribute('aria-label',`${display(item)} · ${description(item)} · Exact model ID: ${item.model||''} · Connection ID: ${item.connection?.id||'Unspecified'}`);
   const copy=make('span','lmp-option-copy');copy.append(make('strong','lmp-model-name',display(item)),make('span','lmp-model-identity',description(item)));
   if(item.reason)copy.append(make('span','lmp-option-reason',String(item.reason)));
   const check=make('span','lmp-check',item.token===value?'✓':'');check.setAttribute('aria-hidden','true');
   row.append(logo(item),copy,check);list.append(row);
  });
  count.textContent=terms.length?`${filtered.length} of ${items.length} models`:`${items.length} model${items.length===1?'':'s'}`;
  empty.hidden=filtered.length>0;list.hidden=filtered.length===0;input.setAttribute('aria-expanded',String(filtered.length>0));
  const next=filtered.find(item=>item.token===highlight&&!item.disabled)||filtered.find(item=>item.token===value&&!item.disabled);
  setHighlighted(next?.token||'');syncSelection();
 }
 function setItems(next){
  if(destroyed)return;
  const seen=new Set();items=(Array.isArray(next)?next:[]).filter(item=>{if(!item||typeof item.token!=='string'||seen.has(item.token))return false;seen.add(item.token);return true;}).map(item=>({...item}));render();
 }
 list.addEventListener('mousedown',event=>{if(event.target.closest('[role=option]'))event.preventDefault();},{signal});
 list.addEventListener('click',event=>{const row=event.target.closest('[role=option]');if(row&&list.contains(row))choose(row.dataset.token);},{signal});
 list.addEventListener('pointermove',event=>{const row=event.target.closest('[role=option]');if(row&&list.contains(row)&&row.getAttribute('aria-disabled')!=='true'&&highlight!==row.dataset.token)setHighlighted(row.dataset.token);},{signal});
 list.addEventListener('error',event=>{const img=event.target;if(!(img instanceof HTMLImageElement)||img.dataset.lmpFailed)return;img.dataset.lmpFailed='true';img.src=fallback;img.alt='';img.closest('[data-surface]')?.setAttribute('data-surface','dark');},{signal,capture:true});
 input.addEventListener('input',()=>{highlight='';render();},{signal});
 clear.addEventListener('click',()=>{input.value='';highlight='';render();input.focus();},{signal});
 input.addEventListener('keydown',event=>{
  if(event.isComposing)return;
  if(event.key==='ArrowDown'||event.key==='ArrowUp'){
   event.preventDefault();const enabled=filtered.filter(item=>!item.disabled);if(!enabled.length)return;
   const index=enabled.findIndex(item=>item.token===highlight),direction=event.key==='ArrowDown'?1:-1;
   const next=index<0?(direction>0?0:enabled.length-1):(index+direction+enabled.length)%enabled.length;setHighlighted(enabled[next].token,true);
  }else if(event.key==='Enter'){event.preventDefault();if(highlight)choose(highlight);}
 },{signal});
 frame.addEventListener('keydown',event=>{if(event.key==='Escape'&&!event.isComposing){event.preventDefault();event.stopPropagation();setHighlighted('');options.onCancel?.();}},{signal});
 setItems(options.items||[]);
 return {setItems,setValue(next){if(destroyed)return;value=String(next??'');syncSelection();},focus(){if(!destroyed)input.focus();},getValue(){return value;},destroy(){if(destroyed)return;destroyed=true;controller.abort();frame.remove();}};
}
window.LegionModelPicker=Object.freeze({mount,inheritValue:''});
})();
