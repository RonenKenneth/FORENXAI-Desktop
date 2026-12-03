'use strict';
const $ = (s) => document.querySelector(s);
const state = { view: 'evidence', evidence: null, analysis: null, cases: [], selectedFlow: null, running: false, investigationReviews: [], investigationReviewsCase: null, investigationReviewsLoading: null, investigationSearch: '', investigationReview: 'All Reviews', investigationClass: 'All Classes', investigationPriority: 'All Priorities' };
const content = $('#content');
const esc = (v) => String(v ?? '—').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmt = (v) => v == null ? '—' : typeof v === 'number' ? v.toLocaleString(undefined, {maximumFractionDigits: 2}) : String(v);
const size = (n) => n == null ? '—' : n < 1024 ? `${n} bytes` : n < 1048576 ? `${(n/1024).toFixed(1)} KB` : `${(n/1048576).toFixed(2)} MB`;
let toastTimer;
function toast(message) { const box = $('#toast'); box.textContent = message; box.hidden = false; clearTimeout(toastTimer); toastTimer = setTimeout(() => box.hidden = true, 8000); }
async function api(path, options) {
  const response = await fetch(path, options);
  let data; try { data = await response.json(); } catch { data = {}; }
  if (!response.ok) throw new Error(typeof data.detail === 'string' ? data.detail : `Request failed (${response.status})`);
  return data;
}
function header(title, sub) { return `<div class="page-header"><h1>${title}</h1><p>${sub}</p></div>`; }
function noAnalysis() { return '<div class="card empty">No report loaded.</div>'; }
function setView(view) {
  state.view = view;
  document.querySelectorAll('.nav').forEach(b => b.classList.toggle('active', b.dataset.view === view));
  render();
  if (view === 'cases') refreshCases();
  if (view === 'reports' && state.analysis) loadReport();
}
function render() {
  if (state.view === 'evidence') return evidence();
  if (state.view === 'dashboard') return dashboard();
  if (state.view === 'xai') return xai();
  if (state.view === 'investigation') return investigation();
  if (state.view === 'cases') return cases();
  if (state.view === 'reports') return reports();
}
function evidence() {
  const e = state.evidence, a = state.analysis;
  content.innerHTML = header('EVIDENCE', 'Network Evidence Acquisition') + `<div class="page-body">
   <div class="card acquire"><div class="eyebrow">NETWORK EVIDENCE</div><h2>Select a PCAP file for forensic analysis</h2><p class="muted">Supported formats: .pcap and .pcapng</p><button class="primary" id="browse">BROWSE PCAP FILE</button></div>
   <div class="card"><h2>EVIDENCE INFORMATION</h2><dl class="info"><dt>Case ID</dt><dd>${esc(e?.case_id || 'Not created')}</dd><dt>File Name</dt><dd>${esc(e?.file_name || 'No evidence selected')}</dd><dt>File Size</dt><dd>${esc(size(e?.file_size))}</dd><dt>SHA-256</dt><dd class="hash">${esc(e?.sha256 || 'Not calculated')}</dd><dt>Status</dt><dd class="${a ? 'status-ok' : 'status-wait'}">${a ? 'Analysis complete' : e ? 'Evidence acquired' : 'Waiting for evidence'}</dd></dl></div>
   <div class="card case-card"><h2>FORENSIC CASE</h2><p class="muted">${e ? `Evidence stored in the local case ${esc(e.case_id)}.` : 'Evidence has not been acquired yet.'}</p></div>
   <button class="success full analysis-button" id="start" ${!e || state.running ? 'disabled' : ''}>${state.running ? 'ANALYSIS IN PROGRESS' : 'START FORENSIC ANALYSIS'}</button></div>`;
  $('#browse').onclick = () => $('#file').click(); $('#start').onclick = start;
}
function safeExternalUrl(value) {
  try { const u=new URL(String(value)); return ['https:', 'http:'].includes(u.protocol) ? u.href : null; } catch { return null; }
}
function recommendationSections(bundle) {
  const items=Array.isArray(bundle?.recommendations)?bundle.recommendations:[];
  const cards=items.map(item=>{
    const refs=(item.flow_references || []).map(r=>`<li>Flow ${esc(r.flow_index)} · ${esc(r.timestamp || 'time unavailable')} · ${esc(r.source_ip)}:${esc(r.source_port)} → ${esc(r.destination_ip)}:${esc(r.destination_port)} · ${esc(r.incident_id || 'no group')} · candidate packets: ${esc((r.candidate_packet_numbers || []).join(', ') || 'none recorded')}${r.candidate_packet_list_truncated?' (list truncated)':''}</li>`).join('');
    const rag=item.rag || {};
    const generated=rag.status==='generated'?`<h3>Local source-grounded suggestions</h3><ul>${(rag.suggestions || []).map(x=>`<li>${esc(x.text)} [${esc((x.citations || []).join(', '))}]</li>`).join('')}</ul>`:'';
    const sources=(item.sources || []).map(source=>{const url=safeExternalUrl(source.url);return `<li>${url?`<a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(source.title || source.id)}</a> — ${esc(url)}`:esc(source.title || source.id)} (${esc(source.scope || 'context')})</li>`;}).join('');
    return `<div class="card section"><h2>${esc(item.predicted_class)} — ${esc(fmt(item.flow_count))} predicted flow(s)</h2><p>${esc(item.summary)}</p><h3>Investigator actions</h3><ul>${(item.actions || []).map(x=>`<li>${esc(x)}</li>`).join('')}</ul><h3>PCAP references</h3><ul>${refs || '<li>No flow references available.</li>'}</ul>${item.omitted_flow_references?`<p>${esc(item.omitted_flow_references)} additional flow references omitted.</p>`:''}${generated}<h3>Reference sources</h3><ul>${sources || '<li>No reviewed source available.</li>'}</ul><p class="muted">${esc(item.source_coverage || '')}</p></div>`;
  }).join('');
  return `<div class="card section"><h2>CASE RECOMMENDATIONS</h2><p>${esc(bundle?.method || 'No recommendations recorded.')}</p><p class="muted">${esc(bundle?.limitations || '')}</p></div>${cards || '<div class="card">No non-benign predictions to summarize.</div>'}`;
}
function suricataSection(result) {
  const s=result || {status:'not_run', reason:'This analysis did not include Suricata.'};
  const current=s.status==='completed' && s.mode==='signature-detection-v1';
  const counts=current?Object.entries(s.event_counts || {}).map(([name,count])=>`${esc(name)}: ${esc(count)}`).join(' · '):'';
  const alerts=current?(s.alerts || []).map(a=>`<tr><td>${esc(a.timestamp || '')}</td><td>${esc(a.signature || '')} (${esc(a.signature_id || '')})</td><td>${esc(a.src_ip || '')}:${esc(a.src_port || '')} → ${esc(a.dest_ip || '')}:${esc(a.dest_port || '')}</td><td>${esc(a.severity ?? '')}</td></tr>`).join(''):'';
  return `<div class="card section"><h2>SURICATA</h2><p>Status: ${esc(s.status)}${s.reason?` — ${esc(s.reason)}`:''}</p>${counts?`<p>Events: ${counts}</p>`:''}${current?`<p>Signature alerts: ${esc(s.alert_count || 0)}${s.alerts_truncated?' (list truncated)':''}</p><table><thead><tr><th>Time</th><th>Signature</th><th>Endpoints</th><th>Severity</th></tr></thead><tbody>${alerts}</tbody></table>`:''}</div>`;
}
function classificationChart(counts,totalFlows) {
  const colors=['#2563eb','#ef4444','#f59e0b','#a855f7','#06b6d4','#22c55e','#f97316','#ec4899'];
  const values=counts.map(([name,value],i)=>({name,value:Number(value),color:colors[i%colors.length]})).filter(x=>Number.isFinite(x.value) && x.value>0);
  const total=values.reduce((sum,x)=>sum+x.value,0);
  let position=0;
  const stops=values.map(x=>{const start=position;position+=x.value/total*100;return `${x.color} ${start.toFixed(6)}% ${position.toFixed(6)}%`;});
  const gradient=total>0?`conic-gradient(${stops.join(',')})`:'#334155';
  const legend=values.map(x=>`<div><span><i class="legend-dot" style="background:${x.color}"></i>${esc(x.name)}</span><strong>${esc(fmt(x.value))}</strong></div>`).join('');
  return `<div class="classification"><div class="donut" style="background:${gradient}"><div><strong>${esc(fmt(totalFlows || 0))}</strong><small>Total ML Flows</small></div></div><div class="classification-legend">${legend || '<span class="muted">No classification data</span>'}</div></div>`;
}
function dashboard() {
  const a=state.analysis, m=a?.ml_analysis?.summary || {}, t=a?.traffic_summary || {}, f=a?.flow_summary || {};
  const counts=Object.entries(m.class_counts || {}), findings=a?.ml_analysis?.findings || [];
  const threats=findings.filter(x=>String(x.predicted_class || '').toLowerCase()!=='benign');
  const selected=threats.find(x=>String(x.flow_index)===String(state.selectedFlow)) || threats[0];
  if(selected) state.selectedFlow=selected.flow_index;
  const explanation=(a?.shap_analysis?.explanations || []).find(x=>String(x.flow_index)===String(selected?.flow_index));
  const rows=threats.map(x=>`<tr class="selectable ${String(x.flow_index)===String(selected?.flow_index)?'selected':''}" data-flow="${esc(x.flow_index)}"><td>${esc(x.flow_index)}</td><td>${esc(x.metadata?.['Src IP'])}</td><td>${esc(x.metadata?.['Dst IP'])}</td><td>${esc(x.predicted_class)}</td><td>${esc(fmt(x.confidence))}</td></tr>`).join('');
  const contributors=explanation?.contributors || [];
  const stats=[['TOTAL PACKETS',t.total_packets,'Packets extracted from evidence'],['FORENSIC FLOWS',f.total_flows,'Flows built from packet evidence'],['TOTAL ML FLOWS',m.total_flows,'Flows analyzed by XGBoost'],['BENIGN',m.benign_flows,'Flows classified as benign'],['THREATS',m.threat_flows,'Potential malicious flows'],['THREAT %',m.threat_percentage == null ? '0.00%' : fmt(m.threat_percentage)+'%','Share of analyzed ML flows']];
  content.innerHTML=`<div class="workspace-page"><div class="workspace-heading"><div><h1>FORENSIC DASHBOARD</h1><p>Network forensic analysis overview</p></div><div class="muted">Status: <strong>${a?'Case loaded':'No case loaded'}</strong></div></div>
  <div class="case-loader"><label for="dashboard-case">Case ID</label><input id="dashboard-case" value="${esc(a?.case_id || '')}"><button id="dashboard-load" class="primary">LOAD CASE</button><span class="muted">Load an existing analyzed FORENXAI case.</span></div>
  <div class="stats dashboard-stats">${stats.map(([k,v,n])=>`<div class="stat"><span class="muted">${k}</span><strong>${esc(v == null ? '0' : fmt(v))}</strong><small>${n}</small></div>`).join('')}</div>
  <div class="dashboard-columns"><div><div class="dark-card"><h2>TRAFFIC CLASSIFICATION</h2><p class="muted">Distribution of analyzed ML flows and detected threat classes</p>${classificationChart(counts,m.total_flows)}</div>
  <div class="dark-card"><h2>DETECTED THREATS</h2><p class="muted">${threats.length} threat flows</p><div class="table-wrap"><table><thead><tr><th>Flow</th><th>Source</th><th>Destination</th><th>Class</th><th>Confidence</th></tr></thead><tbody>${rows || '<tr><td colspan="5" class="empty">No threat flows available.</td></tr>'}</tbody></table></div></div></div>
  <div><div class="dark-card"><div class="flex spread"><div><h2>SELECTED THREAT</h2><p class="muted">${esc(selected?.predicted_class || 'Select a threat flow')}</p></div><button id="open-xai" class="primary" ${selected?'':'disabled'}>OPEN XAI</button></div><dl class="info">${detailRow('Flow Index',selected?.flow_index)}${detailRow('Confidence',selected?fmt(selected.confidence):'--')}${detailRow('Explanation',selected?.recommendation?.summary || 'Select a row below')}</dl></div>
  <div class="dark-card"><h2>TOP SHAP CONTRIBUTORS</h2><p class="muted">Features with the greatest influence on the selected prediction</p><div class="table-wrap"><table><thead><tr><th>#</th><th>Feature</th><th>Observed Value</th><th>SHAP Value</th><th>Direction</th></tr></thead><tbody>${contributors.map((c,i)=>`<tr><td>${i+1}</td><td>${esc(c.feature)}</td><td>${esc(fmt(c.raw_value))}</td><td>${esc(fmt(c.shap_value))}</td><td>${Number(c.shap_value)>=0?'Increases':'Decreases'}</td></tr>`).join('') || '<tr><td colspan="5" class="empty">Select a threat flow.</td></tr>'}</tbody></table></div></div></div></div>
  </div>`;
  $('#dashboard-load').onclick=async()=>{await refreshCases();await openCase($('#dashboard-case').value.trim());};
  $('#open-xai').onclick=()=>setView('xai');
  document.querySelectorAll('.selectable[data-flow]').forEach(row=>row.onclick=()=>{state.selectedFlow=row.dataset.flow;dashboard();});
}
function buildShapExplanation(selected, explanation) {
  if (!selected) return 'Select a threat flow to view its SHAP explanation.';
  if (!explanation) return 'No SHAP explanation was found for this flow.';
  const contributors=Array.isArray(explanation.contributors)?explanation.contributors:[];
  const confidence=Number(selected.confidence);
  const confidenceText=selected.confidence!=null && Number.isFinite(confidence)?`${(confidence*100).toFixed(2)}%`:'--';
  const predictedClass=selected.predicted_class || explanation.predicted_class || '—';
  if (!contributors.length) return `The model classified this flow as ${predictedClass} with ${confidenceText} confidence, but no SHAP contributors were available.`;
  const strongest=[...contributors].sort((a,b)=>Math.abs(Number(b.shap_value)||0)-Math.abs(Number(a.shap_value)||0))[0];
  const shap=Number(strongest.shap_value);
  const direction=!Number.isFinite(shap)?'influenced':shap>0?'supported':shap<0?'opposed':'had a neutral effect on';
  return `The model classified this network flow as ${predictedClass} with ${confidenceText} confidence. The strongest SHAP contributor was "${strongest.feature}". Its observed value ${direction} the predicted class. The table below lists the most influential features for this prediction.`;
}
function xai() {
  const a=state.analysis, findings=(a?.ml_analysis?.findings || []).filter(x=>String(x.predicted_class || '').toLowerCase()!=='benign');
  const selected=findings.find(x=>String(x.flow_index)===String(state.selectedFlow)) || findings[0];
  if(selected)state.selectedFlow=selected.flow_index;
  const x=(a?.shap_analysis?.explanations || []).find(x=>String(x.flow_index)===String(selected?.flow_index));
  const contributors=x?.contributors || [];
  const rows=findings.map(f=>`<tr class="selectable ${String(f.flow_index)===String(selected?.flow_index)?'selected':''}" data-flow="${esc(f.flow_index)}"><td>${esc(f.flow_index)}</td><td>${esc(f.predicted_class)}</td><td>${esc(fmt(f.confidence))}</td></tr>`).join('');
  content.innerHTML=`<div class="workspace-page"><div class="workspace-heading"><div><h1>XAI ANALYSIS</h1><p>Explainable AI analysis of detected network threats</p></div></div><div class="case-loader"><label for="xai-case">Case ID</label><input id="xai-case" value="${esc(a?.case_id || '')}"><button id="xai-load" class="primary">LOAD CASE</button><span class="muted">${a?'Case loaded':'No case loaded'}</span></div>
  <div class="xai-columns"><div class="dark-card"><h2>DETECTED THREATS</h2><p class="muted">${findings.length} threat flows</p><table><thead><tr><th>Flow</th><th>Class</th><th>Confidence</th></tr></thead><tbody>${rows || '<tr><td colspan="3" class="empty">No threat flows available.</td></tr>'}</tbody></table></div>
  <div class="dark-card"><div class="flex spread"><div><h2>WHY THIS DECISION</h2><p>${esc(selected?.predicted_class || 'Select a detected threat')}</p></div><div class="muted">Confidence<br><strong>${esc(selected?fmt(selected.confidence):'--')}</strong></div></div><div class="inset">${esc(buildShapExplanation(selected,x))}</div>
  <div class="inset"><h2>GENAI EXPLANATION</h2><p class="muted">Grounded narration generated locally from XGBoost and TreeSHAP evidence</p><p>${esc(x?.narration || 'Not generated')}</p></div>
  <h2>TOP SHAP CONTRIBUTORS</h2><p class="muted">Most influential features for the selected prediction</p><table><thead><tr><th>#</th><th>Feature</th><th>Observed Value</th><th>SHAP Value</th><th>Direction</th></tr></thead><tbody>${contributors.map((c,i)=>`<tr><td>${i+1}</td><td>${esc(c.feature)}</td><td>${esc(fmt(c.raw_value))}</td><td>${esc(fmt(c.shap_value))}</td><td>${Number(c.shap_value)>=0?'Increases':'Decreases'}</td></tr>`).join('') || '<tr><td colspan="5" class="empty">No explanation available.</td></tr>'}</tbody></table>
  <div class="inset"><h2>RECOMMENDED ACTIONS</h2><p class="muted">Investigator guidance for the selected threat classification</p><p>${esc(selected?.recommendation?.summary || 'Select a detected threat to view recommended actions.')}</p></div>
  <div class="inset"><h2>INVESTIGATOR REVIEW</h2><p class="muted">Record the investigator’s assessment of the selected threat flow.</p>${selected?`<div class="field"><label for="decision">Decision</label><select id="decision"><option value="">Select a decision</option><option>Confirmed</option><option>Rejected</option><option>Inconclusive</option></select></div><div class="field"><label for="notes">Investigator Notes</label><textarea id="notes" placeholder="Add investigation notes"></textarea></div><button id="save-review" class="primary">SAVE REVIEW</button><div id="review-list" class="muted section">Loading reviews…</div>`:'<p class="muted">No review saved for the selected flow.</p>'}</div></div></div></div>`;
  $('#xai-load').onclick=async()=>{await refreshCases();await openCase($('#xai-case').value.trim(),'xai');};
  document.querySelectorAll('.selectable[data-flow]').forEach(row=>row.onclick=()=>{state.selectedFlow=row.dataset.flow;xai();});
  if(selected){$('#save-review').onclick=saveReview;loadReviews();}
}
async function refreshInvestigationReviews(caseId) {
 if (!caseId || state.investigationReviewsLoading === caseId) return;
 state.investigationReviewsLoading = caseId;
 try {
  const result = await api(`/analysis/${encodeURIComponent(caseId)}/reviews`);
  if (state.analysis?.case_id !== caseId) return;
  state.investigationReviews = Array.isArray(result.reviews) ? result.reviews : [];
  state.investigationReviewsCase = caseId;
 } catch (error) {
  if (state.analysis?.case_id === caseId) { state.investigationReviewsCase = caseId; state.investigationReviews = []; toast(`Could not load investigator reviews: ${error.message}`); }
 } finally {
  if (state.investigationReviewsLoading === caseId) state.investigationReviewsLoading = null;
  if (state.view === 'investigation' && state.analysis?.case_id === caseId) investigation();
 }
}
function investigation() {
 const a=state.analysis, caseId=a?.case_id;
 if (caseId && state.investigationReviewsCase !== caseId) refreshInvestigationReviews(caseId);
 const reviews=state.investigationReviewsCase===caseId ? state.investigationReviews : [];
 const incidents=Array.isArray(a?.incident_analysis?.incidents)?a.incident_analysis.incidents:[];
 const rows=(a?.ml_analysis?.findings || []).filter(f=>String(f.predicted_class || '').toLowerCase()!=='benign').map(f=>{
  const review=reviews.find(r=>String(r.flow_index)===String(f.flow_index));
  const incident=incidents.find(i=>(i.timeline || []).some(t=>String(t.flow_index)===String(f.flow_index)));
  return {finding:f, decision:review?.decision || 'Unreviewed', priority:typeof incident?.priority_score==='number'?incident.priority_score:null,
   priorityReason:incident?.priority_reason || 'No group priority was recorded for this flow.'};
 }).sort((a,b)=>(a.decision==='Unreviewed'?0:1)-(b.decision==='Unreviewed'?0:1) || (b.priority ?? -1)-(a.priority ?? -1));
 const classes=[...new Set(rows.map(r=>r.finding.predicted_class).filter(Boolean))].sort();
 if(state.investigationClass!=='All Classes' && !classes.includes(state.investigationClass))state.investigationClass='All Classes';
 const term=state.investigationSearch.trim().toLowerCase();
 const filtered=rows.filter(r=>{
  const f=r.finding, m=f.metadata || {};
  const haystack=`${f.flow_index} ${f.predicted_class} ${m['Src IP'] || ''}:${m['Src Port'] || ''} ${m['Dst IP'] || ''}:${m['Dst Port'] || ''}`.toLowerCase();
  const available=r.priority==null?'Priority unavailable':'Priority assigned';
  return (!term || haystack.includes(term)) && (state.investigationReview==='All Reviews' || state.investigationReview===r.decision) && (state.investigationClass==='All Classes' || state.investigationClass===f.predicted_class) && (state.investigationPriority==='All Priorities' || state.investigationPriority===available);
 });
 const selected=filtered.find(r=>String(r.finding.flow_index)===String(state.selectedFlow));
 const counts=Object.fromEntries(['Unreviewed','Confirmed','Rejected','Inconclusive'].map(v=>[v,rows.filter(r=>r.decision===v).length]));
 const reviewed=counts.Confirmed+counts.Rejected+counts.Inconclusive, percent=rows.length?reviewed/rows.length*100:0;
 const options=(values,current)=>values.map(v=>`<option ${v===current?'selected':''}>${esc(v)}</option>`).join('');
 content.innerHTML=`<div class="workspace-page"><div class="workspace-heading"><div><h1>Investigation Workspace</h1><p>Case: ${esc(caseId || '--')}</p></div><button id="review-selected" class="primary" ${selected?'':'disabled'}>Review Selected Flow</button></div>
 <div class="dark-card"><div class="investigation-filters"><div class="field"><label for="invest-search">SEARCH</label><input id="invest-search" value="${esc(state.investigationSearch)}" placeholder="Search flows, addresses or classes"></div><div class="field"><label for="review-filter">REVIEW STATUS</label><select id="review-filter">${options(['All Reviews','Unreviewed','Confirmed','Rejected','Inconclusive'],state.investigationReview)}</select></div><div class="field"><label for="class-filter">THREAT CLASS</label><select id="class-filter">${options(['All Classes',...classes],state.investigationClass)}</select></div><div class="field"><label for="priority-filter">PRIORITY</label><select id="priority-filter">${options(['All Priorities','Priority assigned','Priority unavailable'],state.investigationPriority)}</select></div></div><div class="flex"><button id="next-unreviewed" class="primary">Next Unreviewed</button><button id="clear-search" class="secondary">Clear Filters</button><span class="muted">${rows.length} threat flow(s) · ${reviewed} reviewed · ${filtered.length} shown</span></div></div>
 <div class="stats investigation-stats">${[['TOTAL THREATS',rows.length],['UNREVIEWED',counts.Unreviewed],['CONFIRMED',counts.Confirmed],['REJECTED',counts.Rejected],['INCONCLUSIVE',counts.Inconclusive]].map(([label,value])=>`<div class="stat"><span class="muted">${label}</span><strong>${value}</strong></div>`).join('')}</div>
 <div class="dark-card section"><div class="flex spread"><span class="muted">${esc(percent.toFixed(1))}% reviewed</span><span class="muted">${caseId && state.investigationReviewsCase!==caseId?'Loading investigator reviews...':filtered.length?'Select a threat flow to continue the investigation.':'No threat flows match the current filters.'}</span></div><div class="review-progress"><div style="width:${percent}%"></div></div><div class="table-wrap"><table><thead><tr><th>Flow</th><th>Predicted Class</th><th>Priority</th><th>Confidence</th><th>Source</th><th>Destination</th><th>Review</th></tr></thead><tbody>${filtered.map(r=>{const f=r.finding,m=f.metadata || {};return `<tr class="selectable ${String(f.flow_index)===String(state.selectedFlow)?'selected':''}" data-flow="${esc(f.flow_index)}"><td>${esc(f.flow_index)}</td><td>${esc(f.predicted_class)}</td><td title="${esc(r.priorityReason)}">${r.priority==null?'—':esc(r.priority)+'/100'}</td><td>${esc(fmt(f.confidence))}</td><td>${esc(m['Src IP'])}:${esc(m['Src Port'])}</td><td>${esc(m['Dst IP'])}:${esc(m['Dst Port'])}</td><td>${esc(r.decision)}</td></tr>`;}).join('') || '<tr><td colspan="7" class="empty">No threat flows available.</td></tr>'}</tbody></table></div></div></div>`;
 $('#invest-search').onchange=e=>{state.investigationSearch=e.target.value;state.selectedFlow=null;investigation();};
 for(const [id,key] of [['review-filter','investigationReview'],['class-filter','investigationClass'],['priority-filter','investigationPriority']]) $(`#${id}`).onchange=e=>{state[key]=e.target.value;state.selectedFlow=null;investigation();};
 $('#clear-search').onclick=()=>{state.investigationSearch='';state.investigationReview='All Reviews';state.investigationClass='All Classes';state.investigationPriority='All Priorities';state.selectedFlow=null;investigation();};
 $('#next-unreviewed').onclick=()=>{const next=filtered.find(r=>r.decision==='Unreviewed');if(!next){toast('No unreviewed threat flows are available in the current filtered view.');return;}state.selectedFlow=next.finding.flow_index;investigation();};
 $('#review-selected').onclick=()=>setView('xai');
 document.querySelectorAll('.selectable[data-flow]').forEach(row=>{row.onclick=()=>{state.selectedFlow=row.dataset.flow;investigation();};row.ondblclick=()=>{state.selectedFlow=row.dataset.flow;setView('xai');};});
}
async function loadReviews(){try{const d=await api(`/analysis/${encodeURIComponent(state.analysis.case_id)}/reviews`);const target=$('#review-list'); if(!target)return; const rows=d.reviews || [];target.innerHTML=rows.length?`<div class="table-wrap"><table><thead><tr><th>Flow</th><th>Decision</th><th>Notes</th></tr></thead><tbody>${rows.map(x=>`<tr><td>${esc(x.flow_index)}</td><td>${esc(x.decision)}</td><td>${esc(x.notes || '—')}</td></tr>`).join('')}</tbody></table></div>`:'No reviews saved for this analysis.';}catch(e){const el=$('#review-list');if(el)el.textContent=e.message;}}
async function saveReview(){if(!$('#decision').value){toast('Select an investigator decision before saving.');return;}try{await api(`/analysis/${encodeURIComponent(state.analysis.case_id)}/review`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({flow_index:Number(state.selectedFlow),decision:$('#decision').value,notes:$('#notes').value,analysis_id:state.analysis.analysis_id || null})});$('#notes').value='';state.investigationReviewsCase=null;await loadReviews();}catch(e){toast(e.message);}}
function cases() {
 const selected=state.selectedCase || '';
 content.innerHTML=`<div class="workspace-page"><div class="workspace-heading"><div><h1>Case Management</h1><p>Review, reopen, and manage stored FORENXAI investigations.</p></div><div class="flex"><button class="secondary" id="refresh-cases">Refresh</button><button class="secondary" id="delete-case" ${selected?'':'disabled'}>Delete Selected Case</button><button class="primary" id="open-selected" ${selected?'':'disabled'}>Open Selected Case</button></div></div><div class="dark-card"><div class="table-wrap"><table><thead><tr><th>Case ID</th><th>Status</th><th>Evidence</th><th>Packets</th><th>ML Flows</th><th>Threats</th><th>Threat %</th><th>Reviewed</th></tr></thead><tbody>${state.cases.map(c=>`<tr class="selectable ${c.case_id===selected?'selected':''}" data-case="${esc(c.case_id)}"><td>${esc(c.case_id)}</td><td>${esc(c.status)}</td><td>${esc(c.evidence_file)}</td><td>${esc(fmt(c.total_packets))}</td><td>${esc(fmt(c.ml_total_flows))}</td><td>${esc(fmt(c.threat_flows))}</td><td>${esc(fmt(c.threat_percentage))}</td><td>${esc(c.has_reviews?'Yes':'No')}</td></tr>`).join('')||'<tr><td colspan="8" class="empty">No saved cases found.</td></tr>'}</tbody></table></div></div></div>`;
 $('#refresh-cases').onclick=refreshCases;
 document.querySelectorAll('.selectable[data-case]').forEach(row=>{row.onclick=()=>{state.selectedCase=row.dataset.case;cases();};row.ondblclick=()=>openCase(row.dataset.case);});
 $('#open-selected').onclick=()=>openCase(state.selectedCase);
 $('#delete-case').onclick=async()=>{const id=state.selectedCase;if(!id || !window.confirm(`Delete case ${id} and its saved evidence? This cannot be undone.`))return;try{await api(`/cases/${encodeURIComponent(id)}`,{method:'DELETE'});if(state.analysis?.case_id===id){state.analysis=null;state.evidence=null;}state.selectedCase=null;await refreshCases();}catch(e){toast(e.message);}};
}
async function refreshCases(){try{const d=await api('/cases');state.cases=Array.isArray(d.cases)?d.cases:[];if(state.view==='cases')cases();}catch(e){toast(e.message);}}
async function openCase(id,target='dashboard'){try{const item=state.cases.find(c=>c.case_id===id);if(!item)throw new Error('Case is no longer available.');let analysis=null;if(item.analysis_exists)analysis=await api(`/analysis/${encodeURIComponent(id)}`);const evidence=analysis?{case_id:id,file_name:item.evidence_file,...analysis}:{case_id:id,file_name:item.evidence_file};state.evidence=evidence;state.analysis=analysis;state.selectedFlow=null;setView(analysis?target:'evidence');}catch(e){toast(e.message);}}
function reports(){content.innerHTML='<div class="workspace-page"><div class="workspace-heading"><div><h1>Forensic Report</h1><p>Review case findings, investigator decisions, and report-ready evidence.</p></div></div>'+(!state.analysis?noAnalysis():`<div class="flex spread report-controls no-print"><div class="flex"><button class="secondary" id="refresh-report">LOAD REPORT</button><button class="secondary" id="export-json" disabled>EXPORT JSON</button><button class="primary" id="print-report" disabled>EXPORT PDF</button></div></div><div id="report"><div class="card muted">Loading report…</div></div>` )+'</div>'; if($('#refresh-report')){$('#refresh-report').onclick=loadReport;$('#print-report').onclick=exportReportPDF;$('#export-json').onclick=exportReportJSON;}}
async function exportReportJSON(){try{const d=await api(`/analysis/${encodeURIComponent(state.analysis.case_id)}/report`);const json=JSON.stringify(d,null,2);const bridge=window.webkit?.messageHandlers?.exportReportJSON;if(bridge){bridge.postMessage(json);return;}const url=URL.createObjectURL(new Blob([json],{type:'application/json'}));const a=document.createElement('a');a.href=url;a.download=`FORENXAI-${state.analysis.case_id}-report.json`;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}catch(e){toast(e.message);}}
function exportReportPDF(){const bridge=window.webkit?.messageHandlers?.exportReportPDF;if(bridge)bridge.postMessage(null);else window.print();}
const detailRow=(label,value,cls='')=>`<dt>${esc(label)}</dt><dd class="${cls}">${esc(value)}</dd>`;
function formatScore(value){return typeof value==='number' && Number.isFinite(value)?value.toFixed(4):fmt(value);}
function renderReport(d){
 const c=d.case || {},m=d.ml_summary || {},t=d.traffic_summary || {},f=d.flow_summary || {},rs=d.review_summary || {};
 const model=d.model_info || m.model_info || {};
 const findings=Array.isArray(d.threat_findings)?d.threat_findings:[];
 const reviews=Array.isArray(d.investigator_reviews)?d.investigator_reviews:[];
 const tiles=[['ML FLOWS',m.total_flows],['BENIGN',m.benign_flows],['THREATS',m.threat_flows],['CONFIRMED',rs.confirmed],['REJECTED',rs.rejected],['INCONCLUSIVE',rs.inconclusive]];
 const classRows=Object.entries(m.class_counts || {}).map(([name,count])=>`<tr><td>${esc(name)}</td><td>${esc(fmt(count))}</td></tr>`).join('');
 const resultRows=findings.map(x=>{const meta=x.metadata || {};return `<tr><td>${esc(x.flow_index)}</td><td>${esc(x.predicted_class)}</td><td>${esc(formatScore(x.confidence))}</td><td>${esc(meta['Src IP'])}</td><td>${esc(meta['Dst IP'])}</td><td>${esc(x.investigator_review?.decision)}</td></tr>`;}).join('');
 const priorityRows=(d.incident_analysis?.incidents || []).map(i=>`<tr><td>${esc(i.incident_id)}</td><td>${esc(i.priority_score)}/100</td><td>${esc(i.priority_reason)}</td></tr>`).join('');
 const reviewRows=reviews.map(x=>`<tr><td>${esc(x.flow_index)}</td><td>${esc(x.decision)}</td><td>${esc(x.notes || '—')}</td><td>${esc(x.review_timestamp)}</td></tr>`).join('');
 return `<div class="card"><h2>CASE INFORMATION</h2><dl class="info">${detailRow('Case ID',c.case_id)}${detailRow('Evidence file',c.evidence_file)}${detailRow('File size',size(c.file_size))}${detailRow('SHA-256',c.sha256,'hash')}</dl></div>
 <div class="card"><h2>MODEL INFORMATION</h2><dl class="info">${detailRow('Model',model.id || 'Not recorded')}${detailRow('Status',model.status || 'Not recorded')}${detailRow('Classes',Array.isArray(model.classes)?model.classes.join(', '):'Not recorded')}${detailRow('Model SHA-256',model.model_sha256 || 'Not recorded','hash')}${detailRow('Preprocessor SHA-256',model.preprocessor_sha256 || 'Not recorded','hash')}${detailRow('Limitations',model.limitations || 'Not recorded')}</dl></div>
 <div class="stats report-stats">${tiles.map(([k,v])=>`<div class="stat"><span class="muted">${k}</span><strong>${esc(fmt(v))}</strong></div>`).join('')}</div>
 <div class="card section"><h2>TRAFFIC SUMMARY</h2><dl class="info">${detailRow('Captured packets',fmt(t.total_packets))}${d.flow_extraction?.counts ? detailRow('Packets processed by extractor',fmt(d.flow_extraction.counts.processed_packets))+detailRow('Skipped fragments',fmt(d.flow_extraction.counts.skipped_fragments))+detailRow('Skipped other packets',fmt(d.flow_extraction.counts.skipped_non_tcp_udp)) : ''}${detailRow('Forensic flows',fmt(f.total_flows))}${detailRow('Classified flows',fmt(m.total_flows))}${detailRow('Threat percentage',m.threat_percentage == null ? '—' : fmt(m.threat_percentage)+'%')}</dl></div>
 <div class="card"><h2>CLASS DISTRIBUTION</h2><div class="table-wrap"><table><thead><tr><th>Predicted class</th><th>Flows</th></tr></thead><tbody>${classRows || '<tr><td colspan="2" class="empty">No class counts available.</td></tr>'}</tbody></table></div></div>
 <div class="card"><h2>THREAT FINDINGS</h2><div class="table-wrap"><table><thead><tr><th>Flow</th><th>Predicted class</th><th>Confidence</th><th>Source</th><th>Destination</th><th>Review</th></tr></thead><tbody>${resultRows || '<tr><td colspan="6" class="empty">No multiclass threat findings available.</td></tr>'}</tbody></table></div></div>
 <div class="card"><h2>REVIEW PRIORITY</h2><div class="table-wrap"><table><thead><tr><th>Group</th><th>Priority</th><th>Why</th></tr></thead><tbody>${priorityRows || '<tr><td colspan="3">No candidate groups.</td></tr>'}</tbody></table></div></div>
 ${suricataSection(d.suricata_analysis)}${recommendationSections(d.case_recommendations)}
 <div class="card"><h2>INVESTIGATOR REVIEWS</h2><div class="table-wrap"><table><thead><tr><th>Flow</th><th>Decision</th><th>Notes</th><th>Recorded</th></tr></thead><tbody>${reviewRows || '<tr><td colspan="4" class="empty">No investigator reviews available.</td></tr>'}</tbody></table></div></div>
`;
}
async function loadReport(){const caseId=state.analysis?.case_id;if(!caseId)return;const button=$('#print-report');if(button)button.disabled=true;const jsonButton=$('#export-json');if(jsonButton)jsonButton.disabled=true;const el=$('#report');if(el)el.innerHTML='<div class="card muted">Loading report…</div>';try{const d=await api(`/analysis/${encodeURIComponent(caseId)}/report`);const target=$('#report');if(target && state.analysis?.case_id===caseId){target.innerHTML=renderReport(d);const current=$('#print-report');if(current)current.disabled=false;const json=$('#export-json');if(json)json.disabled=false;}}catch(e){const target=$('#report');if(target && state.analysis?.case_id===caseId)target.innerHTML=`<div class="card">Could not load report: ${esc(e.message)}</div>`;}}
$('#file').onchange=async function(){const file=this.files[0];this.value='';if(!file)return;if(!/\.(pcap|pcapng)$/i.test(file.name)){toast('Please select a .pcap or .pcapng file.');return;}try{toast('Acquiring evidence…');const e=await api(`/mac/evidence?filename=${encodeURIComponent(file.name)}`,{method:'POST',headers:{'Content-Type':'application/octet-stream'},body:file});state.evidence=e;state.analysis=null;state.selectedFlow=null;$('#toast').hidden=true;render();}catch(e){toast(e.message);}};
async function readProgressBaseline(caseId){
  // If the old attempt cannot be read promptly, suppress stage polling: it may be stale.
  const controller=new AbortController(), timeout=setTimeout(()=>controller.abort(),1200);
  try { return {known:true, id:(await api(`/analysis/${encodeURIComponent(caseId)}/progress`,{signal:controller.signal})).id || null}; }
  catch { return {known:false, id:null}; }
  finally { clearTimeout(timeout); }
}
async function start(){
 if(!state.evidence || state.running)return;
 state.running=true;render();
 const modal=$('#modal'), progress=$('#progress-bar'), stage=$('#progress-stage'), elapsed=$('#elapsed');
 modal.hidden=false;progress.className='progress-bar';stage.className='';stage.textContent='Preparing analysis…';elapsed.textContent='Elapsed time: 00:00';$('#close-modal').hidden=true;$('#view-results').hidden=true;$('#dismiss-error').hidden=true;
 const evidence={...state.evidence};let started=Date.now(), active=true;
 const clock=setInterval(()=>{const sec=Math.floor((Date.now()-started)/1000);elapsed.textContent=`Elapsed time: ${String(Math.floor(sec/60)).padStart(2,'0')}:${String(sec%60).padStart(2,'0')}`;},1000);
 const baseline=await readProgressBaseline(evidence.case_id);
 const poll=async()=>{if(!baseline.known)return;try{const p=await api(`/analysis/${encodeURIComponent(evidence.case_id)}/progress`);if(active && p.id && p.id!==baseline.id && p.status==='running' && p.stage)stage.textContent=p.stage+'…';}catch{}};
 const interval=setInterval(poll,1300);
 try{
  await api('/analysis/start',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({case_id:evidence.case_id,file_name:evidence.file_name})});
  active=false;clearInterval(interval);
  // Once a new result has been committed, an older result must not appear current.
  state.analysis=null;
  try{
   state.analysis=await api(`/analysis/${encodeURIComponent(evidence.case_id)}`);
   stage.textContent='Analysis complete.';stage.className='status-ok';progress.className='progress-bar done';$('#view-results').hidden=false;
  }catch(e){
   stage.textContent=`Analysis completed, but the saved result could not be loaded: ${e.message}`;stage.className='status-ok';progress.className='progress-bar done';$('#dismiss-error').hidden=false;
  }
  $('#close-modal').hidden=false;
 }catch(e){
  active=false;clearInterval(interval);
  stage.textContent=`Analysis failed: ${e.message}`;stage.className='';progress.className='progress-bar failed';$('#dismiss-error').hidden=false;$('#close-modal').hidden=false;
 }finally{active=false;clearInterval(interval);clearInterval(clock);state.running=false;render();}
}
$('#view-results').onclick=()=>{$('#modal').hidden=true;setView('dashboard');};$('#dismiss-error').onclick=()=>$('#modal').hidden=true;$('#close-modal').onclick=()=>$('#modal').hidden=true;
document.querySelectorAll('.nav').forEach(x=>x.onclick=()=>setView(x.dataset.view));
async function checkHealth(){try{await api('/health');$('#health-dot').className='dot ready';$('#health-text').textContent='System Ready';}catch{$('#health-dot').className='dot offline';$('#health-text').textContent='Backend unavailable';}}
render();checkHealth();setInterval(checkHealth,30000);
