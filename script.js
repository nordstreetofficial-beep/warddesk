const PB=[
{t:"Suspected ransomware or malware",b:1,o:"IT security lead and management, immediately",k:["ransom","encrypt","files locked","cannot open files","bitcoin","pay to unlock","virus","malware"],
 s:["Disconnect the device from Wi-Fi and unplug the network cable. Do not power it off.","Do not click anything on the ransom screen and do not pay.","Write down the time, what you were doing and any affected file names.","Call IT security now and keep the device isolated until they arrive."],
 e:"Escalate immediately. This is a possible security incident."},
{t:"Medical device or monitor connectivity",b:1,o:"Biomedical engineering, immediately",k:["ventilator","infusion","syringe pump","ecg","patient monitor","medical device","defibrillator","telemetry"],
 s:["Check the patient first. Use manual or backup monitoring under your clinical protocol.","Do not restart, update or reconfigure the device software.","Note the device ID, location and the exact message on screen.","Call biomedical engineering. IT only supports the network side."],
 e:"Clinical staff decide patient care. IT never changes clinical device settings."},
{t:"Network or Wi-Fi outage",b:2,o:"IT on-call (network)",k:["wifi","wi-fi","network","internet","no connection","offline","cannot connect","can't connect","ethernet","disconnect"],
 s:["Check whether it is one device or many.","Toggle Wi-Fi off and on, or re-seat the network cable.","Try a known-good device or a different wall port.","If several devices are down, note the room and time and call IT. Do not reboot shared network gear."],
 e:"Escalate if more than one device is down or a critical area is affected."},
{t:"Clinical system slow, frozen or down",b:2,o:"IT on-call and system vendor support",k:["emr","patient record","hospital system","clinic system","slow","freez","hang","not loading","timeout","time out","crash"],
 s:["Check whether it is one PC or everyone.","Close and reopen the application. For web systems, refresh and clear the browser cache.","Try another PC. If the system stays down, switch to your downtime procedure.","Record the exact error text and the time."],
 e:"Escalate if several users are affected or patient-facing work is delayed."},
{t:"Imaging or PACS access problem",b:2,o:"IT on-call and radiology system vendor",k:["pacs","x-ray","xray","ct scan","mri","ultrasound","dicom","radiology","imaging"],
 s:["Confirm whether images cannot be viewed or cannot be sent from the machine.","Try a second viewing workstation.","Check that workstation's network connection.","Note the study or accession number. Leave patient names out of the ticket."],
 e:"Escalate if urgent imaging results are delayed."},
{t:"Suspicious email or phishing",b:2,o:"IT security",k:["phish","suspicious email","scam","clicked a link","clicked the link","spam","fake email","suspicious link"],
 s:["Do not click links or open attachments.","If you already clicked, disconnect from the network and change your password from another device.","Forward the email to IT as an attachment.","Keep the email until IT says you can delete it."],
 e:"Escalate immediately if you entered a password or opened an attachment."},
{t:"Login or account lockout",b:3,o:"IT service desk",k:["password","locked out","login","log in","sign in","account locked","expired","forgot","access denied"],
 s:["Check caps lock and the keyboard language.","Use the official self-service reset if your site has one.","If the account is locked, wait for the lockout period set by your policy.","Contact IT with your username. Never share your password."],
 e:"Escalate if access is needed urgently for patient care, or lockouts repeat (possible attack)."},
{t:"Printer problem",b:3,o:"IT service desk",k:["printer","printing","print","paper jam","toner","queue","spooler"],
 s:["Check power, paper, toner and the cable or Wi-Fi.","Clear any jam.","Cancel stuck print jobs and try again.","Use another printer while this one is fixed."],
 e:"Escalate if prescription or lab printing is blocked in a patient-facing area."},
{t:"Barcode, wristband or label device",b:3,o:"IT service desk",k:["barcode scanner","scanner","scan gun","handheld","wristband","label printer","barcode printer","zebra","sticker","specimen label"],
 s:["Check power, battery and the cable or pairing.","Reload the label roll or wristband stock and recalibrate if the device has a button for it.","Test with a different device.","Use your manual labelling procedure if patient identification is affected."],
 e:"Escalate if patient or specimen identification cannot be completed safely."},
{t:"Workstation will not start or display",b:3,o:"IT service desk",k:["workstation","computer","desktop","laptop","black screen","blue screen","boot","won't start","wont start","not turning on"],
 s:["Check power cable, monitor cable and the power strip.","Hold the power button for ten seconds, wait, then start again.","Note any error code on a blue screen.","Move to a spare workstation and tell IT the asset tag."],
 e:"Escalate if it is the only workstation in a clinical area."}];
const FB={t:"General IT issue (no playbook matched)",b:3,o:"IT service desk",k:[],s:["Write down exactly what you were doing and what you saw.","Check whether anyone else is affected.","Try the same task on another device.","Send the details to IT using the handover note below."],e:"Escalate if it blocks patient care or affects more than one person."};
const SLA={1:"respond now",2:"within 15 minutes",3:"within 1 hour",4:"the same working day"};
const IMPACT=/\b(everyone|whole|entire|multiple|several|every|all (?:staff|pcs|computers|devices))\b/i;
const CARE=/\b(patient|icu|emergency|theatre|operating room|operating theatre|medication|dispens|bedside|resus)/i;
const RED=[[/\b\d{6}-?\d{2}-?\d{4}\b/g,"[NRIC]"],[/(?<!\d)(?:\+?60[- ]?|0)1\d[- ]?\d{3,4}[- ]?\d{4}(?!\d)/g,"[PHONE]"],[/[\w.+-]+@[\w-]+\.[\w.-]+/g,"[EMAIL]"],[/\b(?:MRN|RN)[:# ]*\d{5,}\b/gi,"[MRN]"]];
const EX={"Ward PCs frozen":"All the computers at the ward 5 nurses’ station are frozen and the patient records will not load. Started 10 minutes ago.","Suspicious email":"I got an email from “IT helpdesk” asking me to confirm my password. I clicked the link before I realised it looked fake.","Label printer":"The wristband printer in admissions is printing blank labels. Contact: aisyah@clinic.my, 012-345 6789."};
let log=[],redacted=0,last=null,fl="all";
function setStatus(r,s){r.status=s;metrics();renderLog();$("stat").textContent=s=="Escalated"?"Escalated. Send the handover note to: "+r.p.o+".":"Marked resolved. Nice work."}
const $=id=>document.getElementById(id);
const esc=s=>String(s).replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
function redact(t){let n=0;for(const[r,tag]of RED){t=t.replace(r,()=>{n++;return tag})}return[t,n]}
function triage(text){
  const t=text.toLowerCase(),r=[];
  for(const p of PB){const h=p.k.filter(k=>new RegExp("\\b"+k.replace(/[.*+?^${}()|[\]\\]/g,"\\$&")).test(t));if(h.length)r.push({p,h})}
  r.sort((a,b)=>b.h.length-a.h.length||a.p.b-b.p.b);
  const top=r[0]||{p:FB,h:[]},wide=IMPACT.test(t),care=CARE.test(t);
  const sev=Math.max(1,top.p.b-(wide?1:0)-(care?1:0));
  return{p:top.p,h:top.h,sev,wide,care,conf:top.h.length>=3?"High":top.h.length==2?"Medium":"Low",alts:r.slice(1,3).map(x=>x.p.t)};
}
function metrics(){
  const m=[["Tickets triaged",log.length],["Urgent (P1 and P2)",log.filter(x=>x.sev<=2).length],["Items redacted",redacted],["Patient-care flags",log.filter(x=>x.care).length],["Resolved",log.filter(x=>x.status=="Resolved").length]];
  $("metrics").innerHTML=m.map(x=>`<div class="metric"><b>${x[1]}</b><span>${x[0]}</span></div>`).join("");
}
function renderLog(){
  const L=log.filter(x=>fl=="all"||(fl=="urgent"&&x.sev<=2)||(fl=="open"&&x.status!="Resolved"));
  $("log").innerHTML=L.length?`<div class="scroll"><table><tr><th>Time</th><th>Location</th><th>Category</th><th>Severity</th><th>Status</th><th>Patient care</th><th>Report (redacted)</th></tr>${L.map(x=>`<tr><td>${esc(x.ts)}</td><td>${esc(x.loc)}</td><td>${esc(x.p.t)}</td><td>P${x.sev}</td><td class="stt ${x.status}">${x.status}</td><td>${x.care?"Yes":"No"}</td><td>${esc(x.text)}</td></tr>`).join("")}</table></div>`:`<p>No tickets yet. Run a triage on the first tab and it will appear here.</p>`;
}
function renderOut(){
  const r=last;if(!r){$("out").innerHTML="";return}
  const note=`WARDDESK HANDOVER ${r.ts}\nSeverity: P${r.sev} (${SLA[r.sev]})\nCategory: ${r.p.t}\nLocation: ${r.loc}\nReported: ${r.text}\nEscalate to: ${r.p.o}`;
  $("out").innerHTML=`<div class="panel P${r.sev}"><div class="tn">P${r.sev}: ${esc(r.p.t)}</div><p>Suggested response: ${SLA[r.sev]}.</p><p>Match confidence: ${r.conf}.</p></div>`
   +(r.care?`<div class="warn">A patient-care area is mentioned, so severity was raised one level.</div>`:"")
   +(r.wide?`<div class="warn">More than one user or area seems affected, so severity was raised one level.</div>`:"")
   +(r.n?`<p class="small">${r.n} sensitive item(s) were redacted before logging.</p>`:"")
   +`<div class="cols"><div><h3>Do this now</h3><div class="prog"><i id="pg"></i></div><p class="small" id="pgt"></p>${r.p.s.map((s,i)=>`<button class="chk" aria-pressed="false" data-i="${i}"><span class="box">✓</span><span class="tx">${esc(s)}</span></button>`).join("")}</div><div><h3>Who to call</h3><p>${esc(r.p.o)}</p><p>${esc(r.p.e)}</p>${r.h.length?`<p class="small">Matched on: ${esc(r.h.join(", "))}</p>`:""}${r.alts.length?`<p class="small">Other possible causes: ${esc(r.alts.join(", "))}</p>`:""}</div></div>`
   +`<h3>Handover note for IT on-call</h3><pre id="note">${esc(note)}</pre><div class="row"><button class="btn alt" id="cp">Copy note</button><button class="btn" id="bEsc">Escalate to IT on-call</button><button class="btn alt" id="bRes">Mark resolved</button></div><p class="small" id="stat" aria-live="polite"></p>`;
  $("cp").onclick=async()=>{try{await navigator.clipboard.writeText(note);$("cp").textContent="Copied"}catch(e){$("cp").textContent="Select the note above and copy it"}};
  const pg=()=>{const n=document.querySelectorAll(".chk[aria-pressed=true]").length,t=r.p.s.length;$("pg").style.width=(n/t*100)+"%";$("pgt").textContent=n+" of "+t+" steps done";return n==t};
  pg();
  document.querySelectorAll(".chk").forEach(b=>b.onclick=()=>{b.setAttribute("aria-pressed",b.getAttribute("aria-pressed")!="true");if(pg()&&r.status=="Open")$("stat").textContent="All steps done. If the problem is fixed, mark it resolved."});
  $("bEsc").onclick=()=>setStatus(r,"Escalated");
  $("bRes").onclick=()=>setStatus(r,"Resolved");
}
$("go").onclick=()=>{
  const raw=$("issue").value.trim();
  if(raw.length<8){$("out").innerHTML=`<div class="warn">Describe the problem in a sentence or two, then run triage again.</div>`;return}
  const[text,n1]=redact(raw),[loc,n2]=redact($("loc").value.trim());
  const r=triage(text);Object.assign(r,{text,loc:loc||"not given",n:n1+n2,ts:new Date().toLocaleString("en-GB",{dateStyle:"medium",timeStyle:"short"})});
  r.status="Open";last=r;redacted+=r.n;log.push(r);metrics();renderLog();renderOut();
};
$("clr").onclick=()=>{log=[];redacted=0;last=null;metrics();renderLog();renderOut()};
$("flt").onclick=e=>{const f=e.target.dataset.f;if(!f)return;fl=f;document.querySelectorAll("#flt button").forEach(b=>b.classList.toggle("on",b===e.target));renderLog()};
$("ex").innerHTML=Object.keys(EX).map(k=>`<button class="btn alt" data-k="${esc(k)}">${esc(k)}</button>`).join("");
$("ex").onclick=e=>{const k=e.target.dataset.k;if(k){$("issue").value=EX[k];$("issue").dispatchEvent(new Event("input"))}};
document.querySelectorAll(".tabs button").forEach(b=>b.onclick=()=>{
  document.querySelectorAll(".tabs button").forEach(x=>x.setAttribute("aria-selected",x===b));
  for(let i=0;i<4;i++)$("t"+i).hidden=i!=b.dataset.t;
});
function impact(){
  const tk=+$("tk").value||0,mn=+$("mn").value||0,sh=+$("sh").value,rt=+$("rt").value||0;
  $("shv").textContent=sh;
  const before=tk*mn/60*4.33,saved=before*sh/100,f=x=>x.toLocaleString("en-US",{maximumFractionDigits:0});
  $("im").innerHTML=[["IT hours saved per month",saved.toFixed(1)],["RM saved per month",f(saved*rt)],["RM saved per year",f(saved*rt*12)]].map(x=>`<div class="metric"><b>${x[1]}</b><span>${x[0]}</span></div>`).join("");
  const w=before?100:0;
  $("bars").innerHTML=`<div class="bar" style="width:${w}%">Today: ${before.toFixed(1)} hours per month</div><div class="bar b" style="width:${before?Math.max(8,(before-saved)/before*100):0}%">With WardDesk: ${(before-saved).toFixed(1)} hours</div>`;
}
["tk","mn","sh","rt"].forEach(i=>$(i).oninput=impact);
$("issue").oninput=()=>{const v=$("issue").value.trim();if(v.length<8){$("live").textContent="";return}const r=triage(redact(v)[0]);$("live").innerHTML=`<i style="display:inline-block;width:12px;height:12px;border-radius:2px;margin-right:.45rem;background:${["","#C62828","#E65100","#F2B705","#2E7D32"][r.sev]}"></i>Live read: P${r.sev}, ${esc(r.p.t)}`};
$("th").onclick=()=>{const d=document.documentElement,dark=d.dataset.theme?d.dataset.theme=="dark":matchMedia("(prefers-color-scheme:dark)").matches;d.dataset.theme=dark?"light":"dark"};
metrics();renderLog();impact();
