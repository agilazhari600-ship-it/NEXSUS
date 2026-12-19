/* NEXUS OSINT — client-side public-source toolkit.
   Local database: IndexedDB. External lookups: Google DNS-over-HTTPS and ipwho.is.
   Use only on assets and data you are authorized to inspect. */
const $ = (s) => document.querySelector(s);
const DB_NAME = "nexus_osint_db", STORE = "investigations";
let db;

function openDB(){
  return new Promise((resolve,reject)=>{
    const req=indexedDB.open(DB_NAME,1);
    req.onupgradeneeded=()=>req.result.createObjectStore(STORE,{keyPath:"id",autoIncrement:true});
    req.onsuccess=()=>{db=req.result;resolve(db)};
    req.onerror=()=>reject(req.error);
  });
}
function saveRecord(type,query,result){
  return new Promise((resolve,reject)=>{
    const tx=db.transaction(STORE,"readwrite");
    tx.objectStore(STORE).add({type,query,result,createdAt:new Date().toISOString()});
    tx.oncomplete=()=>{renderHistory();updateStats();resolve()};
    tx.onerror=()=>reject(tx.error);
  });
}
function getRecords(){
  return new Promise((resolve,reject)=>{
    const req=db.transaction(STORE).objectStore(STORE).getAll();
    req.onsuccess=()=>resolve(req.result.sort((a,b)=>b.id-a.id));
    req.onerror=()=>reject(req.error);
  });
}
function deleteRecord(id){
  return new Promise((resolve,reject)=>{
    const tx=db.transaction(STORE,"readwrite");tx.objectStore(STORE).delete(Number(id));
    tx.oncomplete=()=>{renderHistory();updateStats();resolve()};
    tx.onerror=()=>reject(tx.error);
  });
}
function clearDB(){
  return new Promise((resolve,reject)=>{
    const tx=db.transaction(STORE,"readwrite");tx.objectStore(STORE).clear();
    tx.oncomplete=()=>{renderHistory();updateStats();resolve()};
    tx.onerror=()=>reject(tx.error);
  });
}
function esc(s){return String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));}
function toast(msg){const el=$("#toast");el.textContent=msg;el.classList.add("show");setTimeout(()=>el.classList.remove("show"),2600);}
function showResult(target,title,items,raw){
  const pairs=Object.entries(items).map(([k,v])=>`<div><span>${esc(k.toUpperCase())}</span><b>${esc(Array.isArray(v)?v.join(", "):v)}</b></div>`).join("");
  target.innerHTML=`<div class="result-card"><h3>${esc(title)}</h3><div class="kv">${pairs}</div><div class="result-actions"><button class="btn btn-ghost" data-copy>Copy result</button><button class="btn btn-ghost" data-json>Download JSON</button></div></div>`;
  target.querySelector("[data-copy]").onclick=()=>{navigator.clipboard?.writeText(JSON.stringify(raw,null,2)).then(()=>toast("Hasil disalin")).catch(()=>toast("Clipboard tidak tersedia"));};
  target.querySelector("[data-json]").onclick=()=>download(`${title.toLowerCase().replace(/\W+/g,"-")}.json`,JSON.stringify(raw,null,2),"application/json");
}
function download(name,content,type){
  const blob=new Blob([content],{type}),url=URL.createObjectURL(blob),a=document.createElement("a");
  a.href=url;a.download=name;a.click();URL.revokeObjectURL(url);
}
function navigate(view){
  document.querySelectorAll(".view").forEach(v=>v.classList.toggle("active",v.id===`view-${view}`));
  document.querySelectorAll(".nav").forEach(n=>n.classList.toggle("active",n.dataset.view===view));
  const active=document.querySelector(`.nav[data-view="${view}"] span`);
  $("#pageTitle").textContent=active?active.textContent:view[0].toUpperCase()+view.slice(1);
  $("#sidebar").classList.remove("open");
}
document.querySelectorAll(".nav").forEach(b=>b.addEventListener("click",()=>navigate(b.dataset.view)));
document.querySelectorAll("[data-goto]").forEach(b=>b.addEventListener("click",()=>navigate(b.dataset.goto)));
$("#menuBtn").onclick=()=>$("#sidebar").classList.toggle("open");

function validDomain(d){
  return d.length<=253 && /^(?=.{1,253}$)(?!-)[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}$/i.test(d) && !d.includes("..");
}
async function dnsQuery(domain,type){
  const u=`https://dns.google/resolve?name=${encodeURIComponent(domain)}&type=${type}`;
  const r=await fetch(u,{headers:{Accept:"application/dns-json"}});
  if(!r.ok)throw new Error(`DNS API error (${r.status})`);
  const j=await r.json();
  return (j.Answer||[]).map(x=>x.data);
}
$("#domainForm").addEventListener("submit",async e=>{
  e.preventDefault();const domain=$("#domainInput").value.trim().toLowerCase().replace(/\.$/,"");
  const out=$("#domainResult");out.innerHTML='<div class="result-card">Mengambil record DNS publik…</div>';
  if(!validDomain(domain)){out.innerHTML='<div class="result-card">Domain tidak valid. Contoh: example.com</div>';return;}
  try{
    const types=["A","AAAA","MX","NS","TXT","CNAME"];
    const results={domain,checkedAt:new Date().toISOString(),records:{}};
    await Promise.all(types.map(async t=>{try{results.records[t]=await dnsQuery(domain,t)}catch{results.records[t]=[]}}));
    const html=types.map(t=>`<div class="result-card"><h3>${t} RECORD</h3><div class="record-list">${(results.records[t].length?results.records[t]:["Tidak ada record yang dikembalikan"]).map(x=>`<span class="record">${esc(x)}</span>`).join("")}</div></div>`).join("");
    out.innerHTML=`<div class="result-card"><h3>DNS results — ${esc(domain)}</h3><div class="kv"><div><span>DOMAIN</span><b>${esc(domain)}</b></div><div><span>CHECKED</span><b>${new Date(results.checkedAt).toLocaleString("id-ID")}</b></div></div></div>${html}`;
    await saveRecord("Domain/DNS",domain,results);out.querySelectorAll(".result-card").forEach(c=>{});
    const exportBtn=document.createElement("button");exportBtn.className="btn btn-ghost";exportBtn.textContent="Download JSON";exportBtn.onclick=()=>download(`${domain}-dns.json`,JSON.stringify(results,null,2),"application/json");out.prepend(exportBtn);
  }catch(err){out.innerHTML=`<div class="result-card">Gagal mengambil DNS: ${esc(err.message)}. Periksa koneksi internet atau coba lagi.</div>`;}
});

function isIPv4(ip){
  const p=ip.split(".");
  return p.length===4&&p.every(x=>/^\d{1,3}$/.test(x)&&Number(x)<=255)&&!(Number(p[0])===0||Number(p[0])===10||Number(p[0])===127||Number(p[0])>=224|| (Number(p[0])===169&&Number(p[1])===254)||(Number(p[0])===172&&Number(p[1])>=16&&Number(p[1])<=31)||(Number(p[0])===192&&Number(p[1])===168));
}
function isIPv6(ip){return ip.includes(":")&&/^[0-9a-f:]+$/i.test(ip)&&!ip.startsWith("fe80:")&&!ip.startsWith("fc")&&!ip.startsWith("fd")&&ip!=="::1"&&ip!=="::";}
$("#ipForm").addEventListener("submit",async e=>{
  e.preventDefault();const ip=$("#ipInput").value.trim(),out=$("#ipResult");
  if(!(isIPv4(ip)||isIPv6(ip))){out.innerHTML='<div class="result-card">IP tidak valid atau termasuk alamat privat/lokal. Masukkan IP publik yang berwenang kamu periksa.</div>';return;}
  out.innerHTML='<div class="result-card">Mengambil informasi IP publik…</div>';
  try{
    const r=await fetch(`https://ipwho.is/${encodeURIComponent(ip)}`);if(!r.ok)throw new Error("Layanan IP tidak merespons");
    const d=await r.json();if(!d.success)throw new Error(d.message||"Lookup gagal");
    const result={ip:d.ip,continent:d.continent,country:d.country,region:d.region,city:d.city,postal:d.postal,latitude:d.latitude,longitude:d.longitude,connection:d.connection?.isp,organization:d.connection?.org,asn:d.connection?.asn,timezone:d.timezone?.id};
    showResult(out,"Public IP lookup",result,result);await saveRecord("IP Lookup",ip,result);
    out.insertAdjacentHTML("beforeend",'<p class="hint">Lokasi hanya perkiraan berdasarkan registrasi/routing IP; bukan lokasi perangkat atau alamat rumah.</p>');
  }catch(err){out.innerHTML=`<div class="result-card">Lookup gagal: ${esc(err.message)}</div>`;}
});

$("#emailForm").addEventListener("submit",async e=>{
  e.preventDefault();const email=$("#emailInput").value.trim(),out=$("#emailResult");
  const parts=email.split("@"),valid=parts.length===2&&/^[^\s@.]+([._%+-][^\s@.]+)*$/.test(parts[0])&&validDomain(parts[1]);
  if(!valid){out.innerHTML='<div class="result-card">Format email tidak valid.</div>';return;}
  out.innerHTML='<div class="result-card">Memeriksa DNS MX domain…</div>';
  try{
    const mx=await dnsQuery(parts[1],"MX"),result={email,format:"Valid",domain:parts[1],mxRecords:mx,mxFound:mx.length>0,scope:"Format + DNS MX only"};
    showResult(out,"Email validation",result,result);await saveRecord("Email format",email,result);
    out.insertAdjacentHTML("beforeend",'<p class="hint">MX record tidak membuktikan mailbox aktif, pemilik email, atau status kebocoran data.</p>');
  }catch(err){out.innerHTML=`<div class="result-card">Pemeriksaan DNS gagal: ${esc(err.message)}</div>`;}
});

const searchSites=[
  ["Google","https://www.google.com/search?q="],
  ["Bing","https://www.bing.com/search?q="],
  ["GitHub","https://github.com/search?q="],
  ["Reddit","https://www.reddit.com/search/?q="]
];
$("#usernameForm").addEventListener("submit",async e=>{
  e.preventDefault();const name=$("#usernameInput").value.trim().replace(/^@/,""),out=$("#usernameResult");
  if(!/^[a-zA-Z0-9._-]{2,40}$/.test(name)){out.innerHTML='<div class="result-card">Gunakan 2–40 karakter: huruf, angka, titik, garis bawah, atau tanda hubung.</div>';return;}
  const links=searchSites.map(([label,url])=>`<div><a href="${url}${encodeURIComponent('"'+name+'"')}" target="_blank" rel="noopener noreferrer">${label} — cari "${esc(name)}" ↗</a></div>`).join("");
  out.innerHTML=`<div class="result-card"><h3>Public search links for @${esc(name)}</h3><div class="link-list">${links}</div><p class="hint">Tautan hanya membuka pencarian publik. Kecocokan username bukan bukti bahwa akun-akun tersebut dimiliki orang yang sama.</p></div>`;
  await saveRecord("Username search",name,{searchEngines:searchSites.map(x=>x[0]),note:"Manual public search links generated"});
});

$("#fileInput").addEventListener("change",async e=>{
  const f=e.target.files[0],out=$("#fileResult");if(!f)return;
  const buffer=await f.arrayBuffer();
  const digest=await crypto.subtle.digest("SHA-256",buffer);
  const sha256=[...new Uint8Array(digest)].map(b=>b.toString(16).padStart(2,"0")).join("");
  const result={name:f.name,sizeBytes:f.size,sizeReadable:formatBytes(f.size),mimeType:f.type||"Tidak diketahui",lastModified:f.lastModified?new Date(f.lastModified).toISOString():"Tidak tersedia",extension:f.name.includes(".")?f.name.split(".").pop().toLowerCase():"Tidak ada",sha256};
  showResult(out,"Local file information + SHA-256",result,result);await saveRecord("File metadata/hash",f.name,result);
  out.insertAdjacentHTML("beforeend",'<p class="hint">File diproses di browser dan tidak diunggah. Informasi EXIF/GPS sengaja tidak diekstrak.</p>');
});
function formatBytes(n){if(!n)return"0 B";const u=["B","KB","MB","GB"];let i=0;while(n>=1024&&i<u.length-1){n/=1024;i++}return`${n.toFixed(2)} ${u[i]}`;}


$("#rdapForm").addEventListener("submit",async e=>{
 e.preventDefault();const domain=$("#rdapInput").value.trim().toLowerCase(),out=$("#rdapResult");
 if(!validDomain(domain)){out.innerHTML='<div class="result-card">Domain tidak valid.</div>';return;}
 out.innerHTML='<div class="result-card">Mengambil data RDAP…</div>';
 try{
  const r=await fetch(`https://rdap.org/domain/${encodeURIComponent(domain)}`);if(!r.ok)throw new Error(`RDAP response ${r.status}`);
  const d=await r.json(),events=(d.events||[]).map(x=>`${x.eventAction}: ${x.eventDate}`),names=(d.nameservers||[]).map(x=>x.ldhName);
  const result={domain:d.ldhName||domain,handle:d.handle||"N/A",status:d.status||[],nameservers:names,events,notices:(d.notices||[]).map(x=>x.title)};
  showResult(out,"RDAP domain information",result,result);await saveRecord("RDAP",domain,result);
  out.insertAdjacentHTML("beforeend",'<p class="hint">RDAP dapat menyembunyikan data kontak. Informasi registrasi bukan verifikasi identitas pemilik.</p>');
 }catch(err){out.innerHTML=`<div class="result-card">RDAP gagal: ${esc(err.message)}.</div>`;}
});
$("#subdomainForm").addEventListener("submit",async e=>{
 e.preventDefault();const domain=$("#subdomainInput").value.trim().toLowerCase(),out=$("#subdomainResult");
 if(!validDomain(domain)){out.innerHTML='<div class="result-card">Domain tidak valid.</div>';return;}
 out.innerHTML='<div class="result-card">Mencari catatan sertifikat publik…</div>';
 try{
  const r=await fetch(`https://crt.sh/?q=%25.${encodeURIComponent(domain)}&output=json`);if(!r.ok)throw new Error(`crt.sh response ${r.status}`);
  const data=await r.json(),hosts=[...new Set(data.flatMap(x=>(x.name_value||"").split("\\n")).map(x=>x.trim().toLowerCase().replace(/^\\*\\./,"")).filter(x=>x===domain||x.endsWith("."+domain)))].sort();
  const result={domain,uniqueHostnames:hosts.length,hostnames:hosts.slice(0,500),source:"crt.sh Certificate Transparency"};
  showResult(out,"Certificate Transparency results",{domain,totalUniqueHostnames:hosts.length,hostnames:hosts.slice(0,80).join(", ")||"Tidak ditemukan"},result);
  await saveRecord("Certificate Transparency",domain,result);
  out.insertAdjacentHTML("beforeend",'<p class="hint">Catatan sertifikat tidak membuktikan host masih aktif atau rentan. Gunakan hanya untuk domain yang kamu kelola/diizinkan.</p>');
 }catch(err){out.innerHTML=`<div class="result-card">Pencarian gagal: ${esc(err.message)}. Layanan publik atau CORS mungkin membatasi akses.</div>`;}
});
$("#webcheckForm").addEventListener("submit",async e=>{
 e.preventDefault();const domain=$("#webcheckInput").value.trim().toLowerCase(),out=$("#webcheckResult");
 if(!validDomain(domain)){out.innerHTML='<div class="result-card">Domain tidak valid.</div>';return;}
 out.innerHTML='<div class="result-card">Memeriksa file publik…</div>';
 const checks=await Promise.all(["/robots.txt","/.well-known/security.txt","/security.txt"].map(async path=>{
  try{const r=await fetch(`https://${domain}${path}`);return {path,status:r.status,readable:true,preview:(await r.text()).slice(0,500)}}
  catch{return {path,status:"Tidak dapat dibaca",readable:false,preview:"CORS atau koneksi membatasi akses browser."}}
 }));
 const result={domain,checkedAt:new Date().toISOString(),checks};
 out.innerHTML=`<div class="result-card"><h3>Public website files — ${esc(domain)}</h3>${checks.map(c=>`<div class="kv" style="margin:8px 0"><div><span>PATH</span><b>${esc(c.path)}</b></div><div><span>STATUS</span><b>${esc(c.status)}</b></div></div><pre style="white-space:pre-wrap;overflow-wrap:anywhere;color:#a9bdd3;font-size:10px;background:#0a1422;padding:10px;border-radius:6px">${esc(c.preview)}</pre>`).join("")}<button class="btn btn-ghost" id="webJson">Download JSON</button></div>`;
 $("#webJson").onclick=()=>download(`${domain}-public-files.json`,JSON.stringify(result,null,2),"application/json");
 await saveRecord("Website public files",domain,result);
 out.insertAdjacentHTML("beforeend",'<p class="hint">Status tidak dapat dibaca bukan berarti file tidak ada.</p>');
});
$("#urlForm").addEventListener("submit",async e=>{
 e.preventDefault();const raw=$("#urlInput").value.trim(),out=$("#urlResult");
 try{
  const u=new URL(raw);if(!["http:","https:"].includes(u.protocol))throw new Error("Hanya URL HTTP/HTTPS yang didukung.");
  const host=u.hostname,flags=[];
  if(u.protocol!=="https:")flags.push("Tidak menggunakan HTTPS");
  if(u.username||u.password)flags.push("URL mengandung userinfo");
  if(host.split(".").some(x=>x.startsWith("xn--")))flags.push("Hostname memakai Punycode/IDN");
  if(/^\\d{1,3}(\\.\\d{1,3}){3}$/.test(host))flags.push("Menggunakan alamat IPv4 langsung");
  if(u.href.length>200)flags.push("URL panjang");
  const result={href:u.href,protocol:u.protocol,hostname:host,port:u.port||"Default",path:u.pathname,queryParameterNames:[...u.searchParams.keys()],fragment:u.hash||"Tidak ada",length:u.href.length,indicators:flags.length?flags:["Tidak ada indikator sederhana yang terdeteksi"]};
  showResult(out,"URL analysis (offline)",result,result);await saveRecord("URL analysis",host,result);
  out.insertAdjacentHTML("beforeend",'<p class="hint">Indikator ini bukan penilaian keamanan atau bukti phishing. URL tidak dikunjungi.</p>');
 }catch(err){out.innerHTML=`<div class="result-card">URL tidak valid: ${esc(err.message)}</div>`;}
});


async function sha256Text(value){
 const data=new TextEncoder().encode(value),digest=await crypto.subtle.digest("SHA-256",data);
 return [...new Uint8Array(digest)].map(b=>b.toString(16).padStart(2,"0")).join("");
}
$("#hashTextBtn").onclick=async()=>{
 const value=$("#textToolInput").value,out=$("#textToolResult");
 if(!value){out.innerHTML='<div class="result-card">Masukkan teks terlebih dahulu.</div>';return;}
 const hash=await sha256Text(value);out.innerHTML=`<div class="result-card"><h3>SHA-256</h3><div class="record">${hash}</div><button class="btn btn-ghost" id="copyTextHash">Copy hash</button></div>`;
 $("#copyTextHash").onclick=()=>navigator.clipboard?.writeText(hash).then(()=>toast("Hash disalin"));
 await saveRecord("Text SHA-256","[teks disembunyikan]",{sha256:hash});
};
$("#base64EncodeBtn").onclick=()=>{
 try{const value=$("#textToolInput").value;const encoded=btoa(unescape(encodeURIComponent(value)));$("#textToolResult").innerHTML=`<div class="result-card"><h3>Base64 encoded</h3><div class="record">${esc(encoded)}</div></div>`;}
 catch(e){toast("Gagal encode teks");}
};
$("#base64DecodeBtn").onclick=()=>{
 try{const value=$("#textToolInput").value;const decoded=decodeURIComponent(escape(atob(value)));$("#textToolResult").innerHTML=`<div class="result-card"><h3>Base64 decoded</h3><div class="record">${esc(decoded)}</div></div>`;}
 catch(e){$("#textToolResult").innerHTML='<div class="result-card">Input Base64 tidak valid.</div>';}
};
$("#dnssecForm").addEventListener("submit",async e=>{
 e.preventDefault();const domain=$("#dnssecInput").value.trim().toLowerCase(),out=$("#dnssecResult");
 if(!validDomain(domain)){out.innerHTML='<div class="result-card">Domain tidak valid.</div>';return;}
 out.innerHTML='<div class="result-card">Memeriksa record keamanan DNS…</div>';
 const checks=[
  ["SPF",`_spf.${domain}`,"TXT"],["DMARC",`_dmarc.${domain}`,"TXT"],["CAA",domain,"CAA"],["DNSKEY",domain,"DNSKEY"],["DS",domain,"DS"],["SOA",domain,"SOA"]
 ];
 // SPF is normally published at the domain apex.
 checks[0][1]=domain;
 const values=await Promise.all(checks.map(async ([label,name,type])=>{
  try{return {label,name,type,records:await dnsQuery(name,type)}}
  catch{return {label,name,type,records:[]}}
 }));
 const spf=values.find(x=>x.label==="SPF").records.some(x=>String(x).toLowerCase().startsWith("v=spf1"));
 const dmarc=values.find(x=>x.label==="DMARC").records.some(x=>String(x).toLowerCase().startsWith("v=dmarc1"));
 const result={domain,spfFound:spf,dmarcFound:dmarc,records:values,checkedAt:new Date().toISOString()};
 out.innerHTML=`<div class="result-card"><h3>DNS security posture — ${esc(domain)}</h3><div class="kv"><div><span>SPF</span><b>${spf?"Record ditemukan":"Tidak ditemukan"}</b></div><div><span>DMARC</span><b>${dmarc?"Record ditemukan":"Tidak ditemukan"}</b></div></div></div>${values.map(x=>`<div class="result-card"><h3>${esc(x.label)} — ${esc(x.name)}</h3><div class="record-list">${(x.records.length?x.records:["Tidak ada record yang dikembalikan"]).map(v=>`<span class="record">${esc(v)}</span>`).join("")}</div></div>`).join("")}`;
 await saveRecord("DNS Security Audit",domain,result);
 out.insertAdjacentHTML("beforeend",'<p class="hint">Ini pemeriksaan keberadaan record, bukan audit konfigurasi penuh. Record DNSKEY/DS bisa tidak terlihat melalui resolver yang digunakan.</p>');
});
$("#compareForm").addEventListener("submit",async e=>{
 e.preventDefault();const a=$("#compareA").value.trim().toLowerCase(),b=$("#compareB").value.trim().toLowerCase(),out=$("#compareResult");
 if(!validDomain(a)||!validDomain(b)){out.innerHTML='<div class="result-card">Kedua domain harus valid.</div>';return;}
 out.innerHTML='<div class="result-card">Membandingkan record DNS…</div>';
 const types=["A","AAAA","MX","NS","TXT","CAA"];
 const [ra,rb]=await Promise.all([a,b].map(async d=>{
  const records={};await Promise.all(types.map(async t=>{try{records[t]=await dnsQuery(d,t)}catch{records[t]=[]}}));return records;
 }));
 const result={domainA:a,domainB:b,records:{[a]:ra,[b]:rb},comparedAt:new Date().toISOString()};
 out.innerHTML=`<div class="result-card"><h3>DNS comparison</h3><div class="kv">${types.map(t=>`<div><span>${t} — ${esc(a)}</span><b>${esc(ra[t].join(" | ")||"—")}</b></div><div><span>${t} — ${esc(b)}</span><b>${esc(rb[t].join(" | ")||"—")}</b></div>`).join("")}</div><button class="btn btn-ghost" id="compareDownload">Download JSON</button></div>`;
 $("#compareDownload").onclick=()=>download("domain-comparison.json",JSON.stringify(result,null,2),"application/json");
 await saveRecord("Domain comparison",`${a} vs ${b}`,result);
});
async function exportCsvReport(){
 const rows=await getRecords(),header=["id","type","query","createdAt","result"];
 const quote=v=>`"${String(v??"").replace(/"/g,'""')}"`;
 const csv=[header.join(","),...rows.map(r=>[r.id,r.type,r.query,r.createdAt,JSON.stringify(r.result)].map(quote).join(","))].join("\n");
 download("nexus-osint-report.csv",csv,"text/csv;charset=utf-8");
}
$("#reportJson").onclick=async()=>{
 const rows=await getRecords();download("nexus-osint-full-report.json",JSON.stringify({generatedAt:new Date().toISOString(),tool:"NEXUS OSINT PLUS",total:rows.length,records:rows},null,2),"application/json");
};
$("#reportCsv").onclick=exportCsvReport;
async function renderReportSummary(){
 const rows=await getRecords(),counts={};
 rows.forEach(r=>counts[r.type]=(counts[r.type]||0)+1);
 $("#reportSummary").innerHTML=`<div class="result-card"><h3>Database summary</h3><div class="kv"><div><span>TOTAL RECORDS</span><b>${rows.length}</b></div><div><span>DATA STORAGE</span><b>Browser IndexedDB</b></div>${Object.entries(counts).map(([k,v])=>`<div><span>${esc(k)}</span><b>${v}</b></div>`).join("")}</div></div>`;
}
document.querySelectorAll('.nav[data-view="report"]').forEach(b=>b.addEventListener("click",renderReportSummary));

async function renderHistory(){
  const rows=await getRecords(),body=$("#historyBody");
  if(!rows.length){body.innerHTML='<tr><td colspan="5" class="empty">Belum ada pemeriksaan.</td></tr>';return;}
  body.innerHTML=rows.map(r=>`<tr><td>${esc(r.type)}</td><td>${esc(r.query)}</td><td>${new Date(r.createdAt).toLocaleString("id-ID")}</td><td>Saved</td><td><button class="btn btn-ghost" data-delete="${r.id}">Delete</button></td></tr>`).join("");
  body.querySelectorAll("[data-delete]").forEach(b=>b.onclick=()=>deleteRecord(b.dataset.delete));
}
async function updateStats(){
  const rows=await getRecords();$("#statCount").textContent=rows.length;
  $("#statDomains").textContent=new Set(rows.filter(x=>x.type==="Domain/DNS").map(x=>x.query)).size;
}
$("#clearHistory").onclick=async()=>{if(confirm("Hapus seluruh riwayat lokal NEXUS OSINT?")){await clearDB();toast("Database lokal dibersihkan");}};
$("#exportAll").onclick=async()=>{
  const rows=await getRecords();download("nexus-osint-report.json",JSON.stringify({generatedAt:new Date().toISOString(),tool:"NEXUS OSINT",records:rows},null,2),"application/json");toast("JSON report dibuat");
};
document.addEventListener("click",async e=>{
  if(e.target.id==="exportCsv"){
    const rows=await getRecords(),header=["id","type","query","createdAt","result"];
    const quote=v=>`"${String(v??"").replace(/"/g,'""')}"`;
    const csv=[header.join(","),...rows.map(r=>[r.id,r.type,r.query,r.createdAt,JSON.stringify(r.result)].map(quote).join(","))].join("\n");
    download("nexus-osint-report.csv",csv,"text/csv;charset=utf-8");
  }
});
(async()=>{
  try{await openDB();await renderHistory();await updateStats();}
  catch(e){toast("Database tidak tersedia: "+e.message);}
  const csvBtn=document.createElement("button");csvBtn.id="exportCsv";csvBtn.className="btn btn-ghost";csvBtn.textContent="Export CSV";$("#exportAll").after(csvBtn);
})();
