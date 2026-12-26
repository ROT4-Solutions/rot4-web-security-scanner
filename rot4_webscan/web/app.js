'use strict';
const $ = (id) => document.getElementById(id);
const states = {pass:'Observed',review:'Needs review',info:'Information',unknown:'Unknown',not_applicable:'Not applicable'};
let live = false, report = null, busy = false;
function element(tag, value, cls) {
  const el = document.createElement(tag);
  if (value !== undefined) el.textContent = String(value);
  if (cls) el.className = cls;
  return el;
}
function message(text) { $('notice').textContent = text; }
function controls() {
  $('scan').disabled = !live || busy || !$('authorized').checked;
  $('demo').disabled = busy;
  $('target').disabled = !live || busy;
  $('authorized').disabled = !live || busy;
}
function renderFindings() {
  const list = $('finding-list');
  list.replaceChildren();
  for (const f of report.findings.filter(f => $('filter').value === 'all' || f.status === $('filter').value)) {
    const article = element('article',undefined,'finding'), body = element('div');
    body.append(element('small',f.category+' / '+f.id),element('h3',f.title),element('p',f.evidence),element('p',f.recommendation,'recommendation'));
    article.append(body,element('span',states[f.status] || 'Unknown','pill '+(Object.hasOwn(states,f.status)?f.status:'unknown')));
    list.append(article);
  }
  if (!list.children.length) list.append(element('p','No findings in this category.'));
}
function render(data) {
  report = data;
  $('results').hidden = false;
  $('export').disabled = false;
  $('target-label').textContent = data.requested_url+' · HTTP '+(data.http_status ?? 'unavailable');
  $('result-mode').textContent = data.mode === 'synthetic-demo' ? 'Synthetic sample' : (data.completed ? 'Live assessment' : 'Incomplete assessment');
  $('metrics').replaceChildren(...Object.entries(states).map(([key,label])=>{
    const el = element('div',undefined,'metric');
    el.append(element('span',label),element('strong',data.summary[key] ?? 0,key)); return el;
  }));
  $('filter').value='all'; renderFindings();
  message(data.limitation ? 'Assessment limited: '+data.limitation : data.mode==='synthetic-demo'?'Sample data only. No live requests were made.':'Assessment finished.');
}
async function sample() {
  busy=true;controls();message('Loading sample…');
  try { const res=await fetch('demo.json',{cache:'no-store'}); if(!res.ok) throw Error(); render(await res.json()); }
  catch { message('Sample could not be loaded. Please reload the page.'); }
  finally {busy=false;controls();}
}
$('demo').addEventListener('click',sample);
$('authorized').addEventListener('change',controls);
$('filter').addEventListener('change',renderFindings);
$('scan-form').addEventListener('submit',async e=>{
  e.preventDefault(); if(!live||busy||!$('authorized').checked) return;
  busy=true;controls();message('Reviewing public response metadata…');
  try {
    const response=await fetch('api/scan',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({target:$('target').value,authorized:true})});
    const data=await response.json();
    if(!response.ok) throw Error(data.error || 'Assessment failed.');
    render(data);
  } catch(e) {message('Assessment failed: '+e.message);}
  finally{busy=false;controls();}
});
$('export').addEventListener('click',()=>{
  if(!report) return;
  const url=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)+'\n'],{type:'application/json'}));
  const a=element('a'); a.href=url; a.download='rot4-security-report.json'; a.click(); setTimeout(()=>URL.revokeObjectURL(url),1000);
});
(async()=>{
  try {const res=await fetch('api/status',{cache:'no-store'});if(res.ok) live=(await res.json()).live===true;}catch{}
  $('connection').textContent=live?'Local engine connected':'Preview mode';
  $('mode').textContent=live?'Local engine':'Public demo';
  $('mode-description').textContent=live?'Enter an authorized public website.':'Explore the interface with sample data. Live scans require the local Python engine.';
  controls(); await sample();
})();
