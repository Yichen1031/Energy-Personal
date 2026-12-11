const $=s=>document.querySelector(s);
const enc=new TextEncoder(),dec=new TextDecoder();
let key=null, data={clients:[],sessions:[],followups:[]}, salt=null, initialized=false;
const DB="energy-local-v1", STORE="vault";
function openDB(){return new Promise((resolve,reject)=>{const r=indexedDB.open(DB,1);r.onupgradeneeded=()=>r.result.createObjectStore(STORE);r.onsuccess=()=>resolve(r.result);r.onerror=()=>reject(r.error)})}
async function dbGet(){const db=await openDB();return new Promise((res,rej)=>{const r=db.transaction(STORE).objectStore(STORE).get("main");r.onsuccess=()=>res(r.result);r.onerror=()=>rej(r.error)})}
async function dbSet(v){const db=await openDB();return new Promise((res,rej)=>{const tx=db.transaction(STORE,"readwrite");tx.objectStore(STORE).put(v,"main");tx.oncomplete=()=>res();tx.onerror=()=>rej(tx.error)})}
const b64=b=>btoa(String.fromCharCode(...new Uint8Array(b)));
const un64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
async function derive(pass,s){const material=await crypto.subtle.importKey("raw",enc.encode(pass),"PBKDF2",false,["deriveKey"]);return crypto.subtle.deriveKey({name:"PBKDF2",salt:s,iterations:310000,hash:"SHA-256"},material,{name:"AES-GCM",length:256},false,["encrypt","decrypt"])}
async function seal(obj,k){const iv=crypto.getRandomValues(new Uint8Array(12));const ct=await crypto.subtle.encrypt({name:"AES-GCM",iv},k,enc.encode(JSON.stringify(obj)));return {iv:b64(iv),ciphertext:b64(ct)}}
async function unseal(box,k){const pt=await crypto.subtle.decrypt({name:"AES-GCM",iv:un64(box.iv)},k,un64(box.ciphertext));return JSON.parse(dec.decode(pt))}
async function persist(){if(!key)return;const box=await seal(data,key);await dbSet({version:1,salt:b64(salt),...box})}
function showApp(){ $("#unlock").hidden=true;$("#app").hidden=false;renderAll(); }

async function unlock(){
  const pass=$("#passphrase").value;
  const msg=$("#unlock-msg");

  if(pass.length<12){
    msg.textContent="請使用至少 12 個字元的密碼。";
    return;
  }

  try {
    const existing=await dbGet();

    if(existing){
      salt=un64(existing.salt);
      key=await derive(pass,salt);
      data=await unseal(existing,key);
      initialized=true;
    }else{
      if(pass!==$("#passphrase2").value){
        msg.textContent="兩次密碼不一致。";
        return;
      }
      salt=crypto.getRandomValues(new Uint8Array(16));
      key=await derive(pass,salt);
      data={clients:[],sessions:[],followups:[]};
      await persist();
      initialized=true;
    }

    showApp();
  }catch(e){
    key=null;
    msg.textContent="資料庫建立或解鎖失敗："+(e.message||"請檢查 Safari 設定。");
  }
}

async function unlock(){const pass=$("#passphrase").value, existing=await dbGet();const msg=$("#unlock-msg");if(pass.length<12){msg.textContent="請使用至少 12 個字元的密碼。";return}
try{if(existing){salt=un64(existing.salt);key=await derive(pass,salt);data=await unseal(existing,key);initialized=true;}else{if(pass!==$("#passphrase2").value){msg.textContent="兩次密碼不一致。";return}salt=crypto.getRandomValues(new Uint8Array(16));key=await derive(pass,salt);data={clients:[],sessions:[],followups:[]};await persist();initialized=true;}showApp()}catch(e){key=null;msg.textContent="無法解鎖。請確認密碼正確；忘記密碼無法重設。"}}
$("#unlock-btn").addEventListener("click",unlock);
document.querySelectorAll(".tab").forEach(b=>b.addEventListener("click",()=>go(b.dataset.tab)));
document.querySelectorAll("[data-go]").forEach(b=>b.addEventListener("click",()=>go(b.dataset.go)));
function go(t){document.querySelectorAll(".view").forEach(v=>v.hidden=true);$("#view-"+t).hidden=false;document.querySelectorAll(".tab").forEach(b=>b.classList.toggle("active",b.dataset.tab===t));renderAll()}
function id(){return crypto.randomUUID()}
function today(){return new Date().toISOString().slice(0,10)}
function formObj(form){return Object.fromEntries(new FormData(form).entries())}
$("#client-form").addEventListener("submit",async e=>{e.preventDefault();const f=formObj(e.target);data.clients.push({id:id(),...f,createdAt:new Date().toISOString()});await persist();e.target.reset();renderAll();alert("客戶檔案已加密儲存於本機。")});
$("#session-form").addEventListener("submit",async e=>{e.preventDefault();const f=formObj(e.target);data.sessions.push({id:id(),...f,pain:Number(f.pain),createdAt:new Date().toISOString()});await persist();e.target.reset();$("#session-form [name=date]").value=today();renderAll();alert("服務紀錄已儲存。")});
$("#follow-form").addEventListener("submit",async e=>{e.preventDefault();const f=formObj(e.target);data.followups.push({id:id(),...f,pain:Number(f.pain),createdAt:new Date().toISOString()});await persist();e.target.reset();$("#follow-form [name=date]").value=today();renderAll();alert("回訪紀錄已儲存。")});
function esc(s=""){return String(s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]))}
function clientName(cid){return data.clients.find(c=>c.id===cid)?.name||"未知客戶"}
function renderAll(){
 $("#client-count").textContent=data.clients.length;$("#session-count").textContent=data.sessions.length;$("#follow-count").textContent=data.sessions.filter(s=>!data.followups.some(f=>f.sessionId===s.id)).length;
 $("#client-list").innerHTML=data.clients.map(c=>`<article class="item"><strong>${esc(c.name)}</strong><p>${esc(c.contact||"未填聯絡方式")}</p><p>${esc(c.health||"未填健康背景")}</p></article>`).join("")||'<p class="muted">尚無客戶。</p>';
 $("#session-client").innerHTML=data.clients.map(c=>`<option value="${esc(c.id)}">${esc(c.name)}</option>`).join("");
 $("#follow-session").innerHTML=data.sessions.map(s=>`<option value="${esc(s.id)}">${esc(clientName(s.clientId))} · ${esc(s.date)} · ${esc(s.area)}</option>`).join("");
 $("#recent-list").innerHTML=data.sessions.slice().reverse().slice(0,5).map(s=>`<article class="item"><strong>${esc(clientName(s.clientId))} · ${esc(s.area)}</strong><p>${esc(s.date)} · 不適 ${s.pain}/10 · ${esc(s.response)}</p></article>`).join("")||"目前沒有紀錄。";
 $("#follow-list").innerHTML=data.followups.slice().reverse().map(f=>{const s=data.sessions.find(x=>x.id===f.sessionId);return `<article class="item"><strong>${esc(s?clientName(s.clientId):"已刪除服務")} · ${esc(f.date)}</strong><p>不適 ${f.pain}/10 · ${esc(f.status)}</p><p>${esc(f.function)} ${esc(f.delayed)}</p></article>`}).join("");
}
$("#pain").addEventListener("input",e=>$("#pain-out").textContent=e.target.value);
$("#follow-pain").addEventListener("input",e=>$("#follow-pain-out").textContent=e.target.value);
$("#session-form [name=date]").value=today();$("#follow-form [name=date]").value=today();

const anatomy={
"肌肉":["胸鎖乳突肌","胸大肌","前三角肌","肱二頭肌","腹直肌","髂腰肌","股四頭肌","脛前肌","斜方肌","提肩胛肌","菱形肌","背闊肌","豎脊肌","多裂肌","臀大肌","臀中肌","梨狀肌","腓腸肌","比目魚肌"],
"神經":["臂叢神經","腋神經","肌皮神經","正中神經","尺神經","橈神經","股神經","閉孔神經","坐骨神經","脛神經","腓總神經"],
"經絡":["手太陰肺經","手陽明大腸經","足陽明胃經","足太陰脾經","手少陰心經","手太陽小腸經","足太陽膀胱經","足少陰腎經","手厥陰心包經","手少陽三焦經","足少陽膽經","足厥陰肝經"]
};
function updateAnatomy(){const t=$("#anatomy-type").value;$("#anatomy-structure").innerHTML=anatomy[t].map(x=>`<option>${x}</option>`).join("");$("#anatomy-info").textContent=`${$("#body-view").value}・${$("#anatomy-depth").value}・${t}：${$("#anatomy-structure").value}\n\n正式圖譜將補入經校對的起止點、功能、神經支配及注意事項。此索引不作為診斷依據。`}
["anatomy-type","body-view","anatomy-depth","anatomy-structure"].forEach(id=>$("#"+id).addEventListener("change",updateAnatomy));updateAnatomy();

$("#export-btn").addEventListener("click",async()=>{try{const envelope={format:"ENERGY-BACKUP",version:1,exportedAt:new Date().toISOString(),salt:b64(salt),...(await seal(data,key))};const blob=new Blob([JSON.stringify(envelope)],{type:"application/json"});const url=URL.createObjectURL(blob);const a=document.createElement("a");a.href=url;a.download=`ENERGY-backup-${today()}.energybackup`;a.click();URL.revokeObjectURL(url);alert("已產生加密備份。請妥善保存檔案，並將密碼分開保管。")}catch(e){alert("備份失敗："+e.message)}});
$("#import-btn").addEventListener("click",async()=>{const file=$("#import-file").files[0];if(!file){alert("請先選擇備份檔。");return}if(!confirm("還原會覆蓋目前資料。你已先備份現有資料嗎？"))return;try{const backup=JSON.parse(await file.text());if(backup.format!=="ENERGY-BACKUP"||backup.version!==1)throw Error("備份格式不相容");const pass=prompt("輸入該備份使用的加密密碼");if(!pass)return;const k=await derive(pass,un64(backup.salt));const restored=await unseal(backup,k);if(!Array.isArray(restored.clients)||!Array.isArray(restored.sessions)||!Array.isArray(restored.followups))throw Error("資料格式錯誤");data=restored;await persist();renderAll();alert("備份還原完成。")}catch(e){alert("還原失敗。請確認檔案及密碼正確。")}});$("#lock-btn").addEventListener("click",lock);
if("serviceWorker"in navigator && location.protocol.startsWith("http"))navigator.serviceWorker.register("./sw.js").catch(()=>{});
(async()=>{const v=await dbGet();if(v){$("#confirm-label").hidden=true;$("#passphrase2").hidden=true;$("#unlock-btn").textContent="解鎖資料庫";}else{$("#unlock-btn").textContent="建立加密資料庫";}})();
