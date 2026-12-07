/* ---------- Authenticated backend adapter ---------- */
const MESH_TOKEN = window.__MESH_TOKEN__ || "";
const VNC_PORT = window.__MESH_VNC_PORT__ || 6080;
const tabCircuits = {};
const tabVnc = {};

function randSuffix(){
  const a = new Uint32Array(1);
  crypto.getRandomValues(a);
  return a[0].toString(36).slice(0, 6);
}

async function apiCall(method, path, bodyObj){
  const opts = { method, headers: { "X-Mesh-Token": MESH_TOKEN } };
  if (bodyObj !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(bodyObj);
  }
  const r = await fetch(path, opts);
  if (!r.ok) throw new Error("API " + path + " -> " + r.status);
  return r.json();
}

function buildRouteSummary(net, tabUrl, circuit){
  const isI2p = /\.i2p(\/|$)/i.test(tabUrl || "");
  return [
    {
      role: "Sandbox",
      place: "bwrap + Xvfb",
      id: circuit ? circuit.slice(-8) : "isolated"
    },
    {
      role: "Hybrid Router",
      place: net.router ? "127.0.0.1:4446 (online)" : "127.0.0.1:4446 (offline)",
      id: net.router ? "fail-closed" : "blocked"
    },
    {
      role: isI2p ? "I2P Tunnel" : "Nym Mixnet",
      place: isI2p
        ? (net.i2p ? "i2pd :4444 (online)" : "i2pd :4444 (offline)")
        : (net.nym ? "SOCKS5 :1080 (online)" : "SOCKS5 :1080 (offline)"),
      id: isI2p ? (net.i2p ? "garlic" : "down") : (net.nym ? "sphinx" : "down")
    }
  ];
}

const backend={
  async status(){
    try {
      const st = await apiCall("GET", "/api/status");
      S.net = { i2p: !!st.i2p, nym: !!st.nym, router: !!st.router, websockify: !!st.websockify };
      return st;
    } catch (e) {
      console.error(e);
      return S.net;
    }
  },
  async navigate(tabId,url){
    if (!tabCircuits[tabId]) tabCircuits[tabId] = 'mesh_' + tabId + '_' + randSuffix();
    const res = await apiCall("POST", "/api/navigate", { url, tab: tabCircuits[tabId] });
    if (res && res.vnc_token) {
      tabVnc[tabId] = { token: res.vnc_token, port: res.vnc_port || VNC_PORT, disp: res.disp };
    }
    await this.status();
    return res;
  },
  async newRoute(tabId){
    const oldTab = tabCircuits[tabId] || '';
    const newTab = 'mesh_' + tabId + '_' + randSuffix();
    tabCircuits[tabId] = newTab;
    const t = (typeof S !== 'undefined' && S.tabs) ? S.tabs.find(x => x.id === tabId) : null;
    const u = (t && t.url && !t.url.startsWith('mesh://')) ? t.url : '';
    try {
      const res = await apiCall("POST", "/api/newroute", { old_tab: oldTab, tab: newTab, url: u });
      if (res) {
        S.net = { i2p: !!res.i2p, nym: !!res.nym, router: !!res.router, websockify: !!res.websockify };
        if (res.vnc_token) tabVnc[tabId] = { token: res.vnc_token, port: res.vnc_port || VNC_PORT, disp: res.disp };
        else delete tabVnc[tabId];
      }
    } catch (e) {
      console.error(e);
    }
    return buildRouteSummary(S.net, u, newTab);
  },
  async newIdentity(){
    Object.keys(tabCircuits).forEach(k => delete tabCircuits[k]);
    Object.keys(tabVnc).forEach(k => delete tabVnc[k]);
    await apiCall("POST", "/api/ident", {}).catch(console.error);
    await this.status();
  },
  async closeTab(tabId){
    delete tabVnc[tabId];
    if (tabCircuits[tabId]) {
      const c = tabCircuits[tabId];
      delete tabCircuits[tabId];
      await apiCall("POST", "/api/close", { tab: c }).catch(console.error);
    }
  },
  async setSecurityLevel(level){
    const res = await apiCall("POST", "/api/config", { level }).catch(console.error);
    if (res && res.tabs) this._syncReloadedTabs(res.tabs);
  },
  async setProtection(key,on){
    const res = await apiCall("POST", "/api/config", { pref: key, val: on ? '1' : '0' }).catch(console.error);
    if (res && res.tabs) this._syncReloadedTabs(res.tabs);
  },
  _syncReloadedTabs(reloaded){
    for (const [tid, circuit] of Object.entries(tabCircuits)) {
      if (reloaded[circuit] && reloaded[circuit].vnc_token) {
        tabVnc[tid] = { token: reloaded[circuit].vnc_token, port: VNC_PORT, disp: reloaded[circuit].disp };
      }
    }
  }
};

/* ---------- State ---------- */
const LEVELS=[
  {k:"standard",n:"Standard",d:"Every feature is on. Best compatibility, least protection."},
  {k:"safer",n:"Safer",d:"Turns off riskier features: scripts run only on secure sites, audio and video wait for a click, some fonts and math symbols are limited. A few sites may look off."},
  {k:"safest",n:"Safest",d:"Static pages only. Scripts, most media and many fonts are blocked. Many sites won’t work, but exposure is lowest."}
];
const PREFS=[
  ["trackers","Block trackers","Stops known tracking requests."],
  ["fingerprint","Make my browser look generic","Reports standard values so you blend in."],
  ["isolate","Keep each tab separate","Tabs never share cookies or storage."],
  ["erase","Erase data when I quit","Clears history, cookies and cache."],
  ["route","Send traffic through relays","Always enforced (network sandbox locked)."]
];
const S={tabs:[],active:null,pop:null,level:"standard",theme:"system",section:"appearance",net:{i2p:false,nym:false,router:false,websockify:false},prefs:{trackers:true,fingerprint:true,isolate:true,erase:true,route:true}};
let n=0;
const $=id=>document.getElementById(id);
const esc=s=>String(s).replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const P={back:"M15 6l-6 6 6 6",fwd:"M9 6l6 6-6 6",reload:"M20 12a8 8 0 1 1-2.5-5.8M20 4v5h-5",
  shield:"M12 3l7 3v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6z",ident:"M5 19l7-7M13 4l7 7-7 7-7-7z",search:"M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-4-4",
  gear:"M4 7h9M17 7h3M4 17h3M11 17h9M15 5v4M9 15v4",lock:"M7 11V8a5 5 0 0 1 10 0v3M6 11h12v9H6z",
  node:"M12 4a2 2 0 1 0 0 .01M5 18a2 2 0 1 0 0 .01M19 18a2 2 0 1 0 0 .01M12 6v5M12 11l-6 6M12 11l6 6"};
const ic=k=>`<svg viewBox="0 0 24 24"><path d="${P[k]}"/></svg>`;
const cur=()=>S.tabs.find(t=>t.id===S.active);

async function addTab(url=""){
  const t={id:++n,title:url?"Settings":"New tab",url,route:await backend.newRoute(n)};
  S.tabs.push(t);S.active=t.id;S.pop=null;render();if(!url)$("url").focus();
}
function closeTab(id){
  backend.closeTab(id);
  const i=S.tabs.findIndex(t=>t.id===id);S.tabs.splice(i,1);
  if(!S.tabs.length)return addTab();
  if(S.active===id)S.active=S.tabs[Math.max(0,i-1)].id;render();
}
async function go(raw){
  const q=raw.trim();if(!q)return;const t=cur();
  const isUrl=/^[\w-]+(\.[\w-]+)+(\/\S*)?$/.test(q)||/^https?:\/\//.test(q);
  const proto=/\.i2p(\/|$)/i.test(q)?"http://":"https://";t.url=isUrl?(/^https?:\/\//.test(q)?q:proto+q):"search:"+q;
  t.title=isUrl?q.replace(/^https?:\/\//,""):q;
  await backend.navigate(t.id,t.url);
  t.route=buildRouteSummary(S.net,t.url,tabCircuits[t.id]);
  render();progress();
}
function statusBadgeText(){
  if(!S.prefs.route)return "Direct connection (relays disabled)";
  const parts=[];
  parts.push(S.net.router?"Router :4446 online":"Router :4446 offline");
  parts.push(S.net.i2p?"I2P :4444 online":"I2P :4444 offline");
  parts.push(S.net.nym?"Nym :1080 online":"Nym :1080 offline");
  return parts.join(" · ");
}
async function newRoute(){const t=cur();t.route=await backend.newRoute(t.id);render()}
async function newIdentity(){
  await backend.newIdentity();S.tabs=[];S.pop=null;await addTab();
}
function progress(){const p=$("prog");p.classList.remove("run");void p.offsetWidth;p.classList.add("run");setTimeout(()=>p.classList.remove("run"),900)}
function flow(r){return `<div class="flow"><div class="fn e"><i></i>You</div>${r.map(h=>`<div class="fl"></div><div class="fn"><i></i>${h.role}<br>${h.place}</div>`).join("")}<div class="fl"></div><div class="fn e"><i></i>Site</div></div>`}
function netHtml(){const r=cur().route;return `<h1>Network</h1><div class="group">${S.prefs.route?r.map(h=>`<div class="row"><div>${esc(h.role)}<small>${esc(h.place)}</small></div><span style="color:var(--muted)">${esc(h.id)}</span></div>`).join(""):`<div class="row"><div>Relays are off<small>Traffic connects directly.</small></div></div>`}</div><button class="btn" data-act="newroute">New route</button>`}
function setLevel(k){S.level=k;backend.setSecurityLevel(k);render()}
function setTheme(t){
  S.theme=t;
  if(t==="system")document.documentElement.removeAttribute("data-theme");
  else document.documentElement.setAttribute("data-theme",t);
  render();
}

/* ---------- Render ---------- */
function render(){
  const t=cur(),L=LEVELS.find(l=>l.k===S.level);
  $("tabs").innerHTML=S.tabs.map(x=>`<div class="tab" role="tab" aria-selected="${x.id===S.active}" data-id="${x.id}" tabindex="0"><span class="fav">${esc((x.title.trim()[0]||"•").toUpperCase())}</span><span class="t">${esc(x.title)}</span><button class="x" data-x="${x.id}" aria-label="Close tab">&#215;</button></div>`).join("")+`<button class="plus" id="plus" aria-label="New tab">+</button>`;
  $("back").innerHTML=ic("back");$("fwd").innerHTML=ic("fwd");$("reload").innerHTML=ic("reload");
  $("route").innerHTML=ic(S.prefs.route?"node":"lock");$("ident").innerHTML=ic("ident");$("gear").innerHTML=ic("gear");
  $("shield").innerHTML=ic("shield")+`<span class="badge">${L.n[0]}</span>`;
  $("url").value=t.url.startsWith("mesh://")?"":t.url.startsWith("search:")?t.url.slice(7):t.url;
  renderPop();renderView(t);
}
function renderPop(){
  const p=$("pop"),t=cur();
  if(!S.pop){p.innerHTML="";return}
  if(S.pop==="route"){
    p.innerHTML=`<div class="pop" style="left:90px"><h3>Connection</h3>${S.prefs.route?t.route.map(h=>`<div class="hop"><span>${esc(h.role)}</span><em>${esc(h.place)} · ${esc(h.id)}</em></div>`).join("")+`<p style="margin-top:8px">.i2p routes via i2pd (:4444); clearnet routes via Nym Mixnet (:1080). Fails closed if offline.</p><button class="btn alt" data-act="route">New route for this tab</button>`:`<p>Relays are off. This tab connects directly and the site can see your address.</p>`}</div>`;
  }else{
    p.innerHTML=`<div class="pop" style="right:10px"><h3>Security level</h3><p>Higher levels block more features and break more sites.</p><div class="seg" role="group">${LEVELS.map(l=>`<button data-lvl="${l.k}" aria-pressed="${l.k===S.level}">${l.n}</button>`).join("")}</div><p style="margin:10px 0 12px">${LEVELS.find(l=>l.k===S.level).d}</p><button class="btn alt" data-act="settings">Open settings</button></div>`;
  }
}
function renderView(t){
  const v=$("view");
  if(t.url==="mesh://settings")return renderSettings(v);
  if(!t.url){
    v.innerHTML=`<div class="home"><div class="in"><img class="mark" alt="Mesh logo" src="/mesh-logo.png"><h1>Browse privately</h1><p class="sub">Each tab starts on a fresh route.</p>
    <form class="search" id="hsearch"><input id="hq" placeholder="Search or enter address" aria-label="Search"><button class="btn" data-act="hsearch" aria-label="Search">${ic("search")}</button></form>
    <span class="status"><i></i>${esc(statusBadgeText())}</span><div class="acts"><button data-act="newroute">${ic("node")}New route</button><button data-act="secure">${ic("shield")}Security level</button><button data-act="ident">${ic("ident")}New identity</button></div></div></div>`;
    return;
  }
  const vncInfo = tabVnc[t.id];
  if (!vncInfo || !vncInfo.token) {
    v.innerHTML=`<div class="home"><div class="in"><span class="status"><i></i>Starting isolated sandbox…</span></div></div>`;
    return;
  }
  const vncHost = window.location.hostname === "localhost" ? "localhost" : "127.0.0.1";
  const wsPath = encodeURIComponent("websockify?token=" + vncInfo.token);
  v.innerHTML=`<iframe src="http://${vncHost}:${vncInfo.port}/vnc_lite.html?autoconnect=1&scale=true&resize=scale&reconnect=1&path=${wsPath}" style="position:absolute; inset:0; width:100%; height:100%; border:none; display:block;"></iframe>`;
}
function renderSettings(v){
  const sec=[["appearance","Appearance"],["security","Security"],["privacy","Privacy"],["network","Network"]];
  let h="";
  if(S.section==="appearance"){
    h=`<h1>Appearance</h1><div class="group"><div class="row"><div>Theme<small>Light, dark, or follow your device.</small></div><div class="seg">${[["light","Light"],["dark","Dark"],["system","Auto"]].map(([k,n])=>`<button data-theme="${k}" aria-pressed="${S.theme===k}">${n}</button>`).join("")}</div></div></div>`;
  }else if(S.section==="security"){
    h=`<h1>Security level</h1><div class="group" role="radiogroup">${LEVELS.map(l=>`<button class="lvl" role="radio" aria-checked="${l.k===S.level}" data-lvl="${l.k}"><span class="r"></span><div><b>${l.n}</b><span>${l.d}</span></div></button>`).join("")}</div>`;
  }else{
    h=S.section==="network"?netHtml():`<h1>Privacy</h1><div class="group">${PREFS.map(([k,a,b])=>`<label class="row"><div>${a}<small>${b}</small></div><input class="sw" type="checkbox" data-pref="${k}" ${S.prefs[k]?"checked":""} ${k==="route"?"disabled":""}></label>`).join("")}</div><div class="group"><div class="row"><div>New identity<small>Closes every tab and starts clean on new routes.</small></div><button class="btn" data-act="ident">Reset</button></div></div>`;
  }
  v.innerHTML=`<div class="set"><nav class="side"><h2>Settings</h2>${sec.map(([k,n])=>`<button data-sec="${k}" aria-current="${S.section===k}">${n}</button>`).join("")}</nav><div class="body">${h}</div></div>`;
}

/* ---------- Events ---------- */
document.addEventListener("submit",e=>{e.preventDefault();});
document.addEventListener("click",e=>{
  const g=s=>e.target.closest(s);
  let el;
  if(g("#plus"))return addTab();
  if(el=g("[data-x]"))return closeTab(+el.dataset.x);
  if(el=g(".tab")){S.active=+el.dataset.id;S.pop=null;return render()}
  if(g("#route")){S.pop=S.pop==="route"?null:"route";return renderPop()}
  if(g("#shield")){S.pop=S.pop==="shield"?null:"shield";return renderPop()}
  if(g("#gear")){const ex=S.tabs.find(t=>t.url==="mesh://settings");if(ex){S.active=ex.id;S.pop=null;return render()}return addTab("mesh://settings")}
  if(g("#ident")||g("[data-act=ident]"))return newIdentity();
  if(g("#reload")){const t=cur();if(t.url)backend.navigate(t.id,t.url);return}
  if(el=g("[data-lvl]"))return setLevel(el.dataset.lvl);
  if(el=g("[data-theme]"))return setTheme(el.dataset.theme);
  if(el=g("[data-sec]")){S.section=el.dataset.sec;return render()}
  if(el=g("[data-act]")){
    const a=el.dataset.act;
    if(a==="route"||a==="newroute")return newRoute();
    if(a==="secure"){S.section="security";S.pop=null;const ex=S.tabs.find(t=>t.url==="mesh://settings");if(ex){S.active=ex.id;return render()}return addTab("mesh://settings")}
    if(a==="settings"){S.pop=null;const ex=S.tabs.find(t=>t.url==="mesh://settings");if(ex){S.active=ex.id;return render()}return addTab("mesh://settings")}
    if(a==="hsearch")return go($("hq").value);
  }
  if(S.pop&&!g("#pop")){S.pop=null;renderPop()}
});
document.addEventListener("change",e=>{
  const k=e.target.dataset&&e.target.dataset.pref;
  if(k==="route"){e.target.checked=true;S.prefs.route=true;return}
  if(k){S.prefs[k]=e.target.checked;backend.setProtection(k,e.target.checked);render()}
});
document.addEventListener("keydown",e=>{
  if(e.key==="Enter"){
    if(e.target.id==="url"){go($("url").value);return}
    if(e.target.id==="hq"){go(e.target.value);return}
    if(e.target.classList.contains("tab")){S.active=+e.target.dataset.id;render();return}
  }
  if(e.key==="Escape"&&S.pop){S.pop=null;renderPop()}
  if((e.ctrlKey||e.metaKey)&&e.key==="t"){e.preventDefault();addTab()}
  if((e.ctrlKey||e.metaKey)&&e.key==="w"){e.preventDefault();closeTab(S.active)}
  if((e.ctrlKey||e.metaKey)&&e.key==="l"){e.preventDefault();$("url").select()}
});
(async()=>{await backend.status();await addTab();})();
