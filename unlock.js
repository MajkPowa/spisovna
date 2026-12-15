// The same implementation runs in the standalone file and in the vault owner.
// The sandboxed report sends only a selection, never an encryption key.
(() => {
  "use strict";
  const encoder = new TextEncoder();
  const decoder = new TextDecoder("utf-8", {fatal:true});
  const channel = "selected-documents-v1";
  const csvBom = "\uFEFF";
  const htmlPolicy = '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; img-src data:; font-src data:; base-uri \'none\'; form-action \'none\'"><meta name="referrer" content="no-referrer">';

  function safeName(name) {
    const clean = String(name || "").normalize("NFC").replace(/[<>:"/\\|?*\x00-\x1f\u202a-\u202e\u2066-\u2069]/g, "-")
      .replace(/^[. ]+|[. ]+$/g, "");
    const parts = clean.match(/^(.*?)(\.[a-z0-9]{1,8})?$/i);
    const base = (parts?.[1] || "Doklad").slice(0, 105);
    return (/^(?:con|prn|aux|nul|com\d|lpt\d)$/i.test(base) ? "_" : "") + base + (parts?.[2] || "");
  }
  function printable(html) {
    const content = String(html || "");
    const meta = '<meta charset="utf-8">' + htmlPolicy;
    if (/<head\b[^>]*>/i.test(content)) return content.replace(/<head\b[^>]*>/i, tag => tag + meta);
    return "<!doctype html>" + meta + content.replace(/<!doctype html>/i, "");
  }
  function withBom(csv) {
    return csvBom + String(csv || "").replace(/^\uFEFF/, "");
  }
  function textFile(payload) {
    if (typeof payload.text !== "string") throw new Error("Missing export text");
    const ext = String(payload.filename).split(".").pop().toLowerCase();
    const types = {csv:"text/csv", html:"text/html", txt:"text/plain"};
    if (!Object.hasOwn(types, ext)) throw new Error("Unsupported extension");
    const body = ext === "csv" ? withBom(payload.text) : ext === "html" ? printable(payload.text) : payload.text;
    return {blob:new Blob([body], {type: types[ext] + ";charset=utf-8"}), filename:safeName(payload.filename)};
  }
  const crcTable = Uint32Array.from({length:256}, (_, index) => {
    let crc = index;
    for (let bit = 0; bit < 8; bit++) crc = (crc >>> 1) ^ ((crc & 1) ? 0xedb88320 : 0);
    return crc;
  });
  function crc32(bytes) {
    let crc = 0xffffffff;
    for (const byte of bytes) crc = crcTable[(crc ^ byte) & 255] ^ (crc >>> 8);
    return (crc ^ 0xffffffff) >>> 0;
  }
  async function digest(bytes) {
    const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
    return Array.from(hash, byte => byte.toString(16).padStart(2, "0")).join("");
  }

  // Store entries without recompressing PDFs. A Blob retains each entry so the
  // whole archive never needs to be concatenated into one JavaScript buffer.
  function zipWriter() {
    const parts = [], directory = [];
    let offset = 0, centralSize = 0;
    const now = new Date();
    const time = now.getHours() << 11 | now.getMinutes() << 5 | now.getSeconds() >> 1;
    const date = (now.getFullYear() - 1980) << 9 | (now.getMonth() + 1) << 5 | now.getDate();
    function add(name, value) {
      const bytes = typeof value === "string" ? encoder.encode(value) : value;
      const path = encoder.encode(name);
      if (directory.length >= 65534 || offset + bytes.length + path.length + 30 >= 0xffffffff) {
        throw new Error("Selection too large for ZIP32");
      }
      const header = new DataView(new ArrayBuffer(30 + path.length));
      header.setUint32(0,0x04034b50,true);
      header.setUint16(4,20,true);
      header.setUint16(6,0x800,true); // UTF-8 filenames.
      header.setUint16(10,time,true);
      header.setUint16(12,date,true);
      header.setUint32(14,crc32(bytes),true);
      header.setUint32(18,bytes.length,true);
      header.setUint32(22,bytes.length,true);
      header.setUint16(26,path.length,true);
      new Uint8Array(header.buffer).set(path,30);
      parts.push(new Blob([header,bytes]));
      const entry = new DataView(new ArrayBuffer(46 + path.length));
      entry.setUint32(0,0x02014b50,true);
      entry.setUint16(4,20,true);
      new Uint8Array(entry.buffer).set(new Uint8Array(header.buffer,4,26),6);
      entry.setUint32(42,offset,true);
      new Uint8Array(entry.buffer).set(path,46);
      directory.push(entry);
      centralSize += entry.byteLength;
      offset += header.byteLength + bytes.length;
    }
    function finish() {
      if (offset + centralSize >= 0xffffffff) throw new Error("ZIP32 directory too large");
      const end = new DataView(new ArrayBuffer(22));
      end.setUint32(0,0x06054b50,true);
      end.setUint16(8,directory.length,true);
      end.setUint16(10,directory.length,true);
      end.setUint32(12,centralSize,true);
      end.setUint32(16,offset,true);
      return new Blob([...parts,...directory,end], {type:"application/zip"});
    }
    return {add,finish};
  }
  function sourceKey(value) {
    const raw = String(value || "").trim();
    if (!raw) return "";
    try {
      const url = new URL(raw);
      if (url.protocol === "file:") return decodeURIComponent(url.pathname).normalize("NFC").toLowerCase();
      if (url.protocol !== "https:") return "";
      if (url.hostname === "drive.google.com" || url.hostname === "docs.google.com") {
        const id = url.pathname.match(/\/d\/([\w-]+)/)?.[1] || url.searchParams.get("id");
        if (id) return "drive:" + id;
      }
      if (url.hostname === "mail.google.com") {
        const id = url.hash.match(/^#(?:all|inbox|sent)\/([\w-]+)$/)?.[1];
        if (id) return "mail:" + id;
      }
      return url.href.replace(/#page=\d+$/i,"");
    } catch { return ""; }
  }
  function resolveSources(sources,catalog) {
    const byHash = new Map(), byUrl = new Map(), selected = new Map();
    const missing = new Set(), shared = new Set(), records = [];
    const files = catalog?.files || {};
    function register(url, path) {
      const key = sourceKey(url);
      if (!key || !Object.hasOwn(files, path)) return;
      const existing = byUrl.get(key);
      if (existing === null) return;
      byUrl.set(key, existing && files[existing].sha !== files[path].sha ? null : path);
    }
    for (const [path,file] of Object.entries(files)) {
      if (!file.sha || path === "Manifest.csv") continue;
      byHash.set(file.sha,path);
      register(file.source,path);
    }
    for (const [url,path] of Object.entries(catalog?.aliases || {})) register(url,path);
    const seen = new Set();
    for (const item of sources) {
      const src = typeof item === "string" ? {url:item} : item || {};
      const label = String(src.label || src.title || src.name || "Podklad");
      const caseName = String(src.caseName || src.client || src.op || "");
      const url = String(src.url || "");
      const key = String(src.archivePath || src.path || "");
      const fingerprint = String(src.sha256 || "").toLowerCase();
      const id = JSON.stringify([caseName,label,key,url,fingerprint,src.pages,src.shared]);
      if (seen.has(id)) continue;
      seen.add(id);
      let candidate = key || url;
      if (!Object.hasOwn(files,candidate)) {
        try { candidate = decodeURIComponent(candidate.split("#")[0].replace(/^\.\//,"")); } catch {}
        if (!Object.hasOwn(files,candidate) && !candidate.includes("://")) {
          candidate = candidate.replace(/^[^/]+\//,"");
        }
      }
      let path = Object.hasOwn(files,candidate) ? candidate : null;
      let ambiguous = false;
      for (const link of [url,src.originalUrl]) {
        if (path) break;
        const maybe = byUrl.get(sourceKey(link));
        if (maybe === null) ambiguous = true;
        if (maybe) path = maybe;
      }
      if (fingerprint) path = byHash.get(fingerprint);
      const file = !src.referenceOnly && path && path !== "Manifest.csv" ? files[path] : null;
      const row = {caseName,caseId:String(src.caseId||""),label,url:String(src.originalUrl || url || key),pages:String(src.pages || ""),
        note:String(src.note || ""),sha:file?.sha || fingerprint, path:"", status:""};
      if (src.shared) {
        row.status = "Společný zdroj, pouze odkaz";
        shared.add(sourceKey(row.url) || key || label);
      } else if (file) {
        if (!selected.has(file.sha)) {
          const index = String(selected.size + 1).padStart(3,"0");
          const suffix = String(file.name||path).match(/\.[a-z0-9]{1,8}$/i)?.[0] || "";
          const base = String(src.documentName||"").replace(/\.[a-z0-9]{1,8}$/i,"");
          const name = "Prilohy/" + index + " – " + safeName(base ? base + suffix : file.name);
          selected.set(file.sha,{file,name});
        }
        row.path = selected.get(file.sha).name;
        row.status = "Přiloženo";
      } else {
        row.status = !catalog ? "Zvolen export bez příloh" : ambiguous ? "Více možných listin, ověřit originál" :
          fingerprint ? "V archivu chybí shodný otisk dokumentu" : "Kopie v archivu nedohledána";
        missing.add(fingerprint || sourceKey(row.url) || key || label);
      }
      records.push(row);
    }
    return {records,selected:[...selected.values()],missing:missing.size,shared:shared.size};
  }
  function esc(value) {
    return String(value || "").replaceAll("&","&amp;").replaceAll("<","&lt;")
      .replaceAll(">","&gt;").replaceAll('"',"&quot;").replaceAll("'","&#39;");
  }
  function sourceManifest(records) {
    const fields = ["Případ","Podklad","Stav","Soubor v balíčku","Odkaz nebo umístění","Strany","Poznámka","SHA-256"];
    const lines = [fields,...records.map(r => [r.caseName,r.label,r.status,r.path,r.url,r.pages,r.note,r.sha])];
    return withBom(lines.map(line => line.map(value => {
      const safe = /^\s*[=+@-]/.test(value) ? "'" + value : value;
      return '"' + safe.replaceAll('"','""') + '"';
    }).join(";")).join("\r\n") + "\r\n");
  }
  function directoryPage(index) {
    let html = '<!doctype html><html lang="cs"><head><title>Přehled příloh</title><style>body{font:16px/1.5 system-ui,sans-serif;color:#142a37;max-width:970px;margin:3rem auto;padding:0 1.5rem}h1{font-size:30px}h2{font-size:20px;margin-top:30px;break-after:avoid}a{color:#145c63}article{border-top:1px solid #d5dfe5;padding:12px 0;break-inside:avoid;overflow-wrap:anywhere}small{display:block;color:#536871}p{margin:4px 0}.notice{color:#8f4c10}@media print{body{margin:0;padding:0;font-size:10pt}}</style></head><body>';
    html += "<h1>Podklady k pohledávkám</h1><p>Přiložené soubory: " + index.selected.length +
      " · Chybějící kopie: " + index.missing + " · Společné zdroje pouze odkazem: " + index.shared + "</p>";
    html += '<p><a href="01-Souhrn.html">Tiskový souhrn</a> · <a href="02-Pohledavky.csv">Přehled pohledávek</a> · <a href="03-Zdroje.csv">Zdrojové údaje a otisky souborů</a></p>';
    let group;
    const rows = [...index.records].sort((a,b) => a.caseName.localeCompare(b.caseName,"cs") || Number(!a.path)-Number(!b.path));
    for (const row of rows) {
      if (group !== row.caseName) {
        group = row.caseName;
        html += '<h2 id="'+esc(row.caseId)+'">'+esc(group || "Společné podklady")+"</h2>";
      }
      const href = row.path ? row.path.split("/").map(encodeURIComponent).join("/") : /^https:\/\//i.test(row.url) ? row.url : "";
      html += "<article>" + (href ? '<a rel="noopener noreferrer" href="' + esc(href) + '">' + esc(row.label) + "</a>" : esc(row.label));
      if (row.pages) html += " · " + esc(row.pages);
      html += row.path ? "<small>" + esc(row.path) + "</small>" : '<small class="notice">' + esc(row.status) + "</small>";
      if (row.note) html += "<small>" + esc(row.note) + "</small>";
      html += "</article>";
    }
    if (!rows.length) html += "<p>K výběru nejsou uvedeny jednotlivé zdroje.</p>";
    return printable(html + "<" + "/body></html>");
  }
  async function createBundle(payload,catalog,readFile,progress) {
    if (!Array.isArray(payload.sources) || typeof payload.csv !== "string" || typeof payload.html !== "string") {
      throw new Error("Invalid bundle request");
    }
    const index = resolveSources(payload.sources,catalog);
    const zip = zipWriter();
    zip.add("00-Prilohy.html",directoryPage(index));
    zip.add("01-Souhrn.html",printable(payload.html));
    zip.add("02-Pohledavky.csv",withBom(payload.csv));
    zip.add("03-Zdroje.csv",sourceManifest(index.records));
    const missing = index.records.filter(s => !s.path);
    if (missing.length) zip.add("04-Podklady-bez-kopie.csv",sourceManifest(missing));
    const files = index.selected.sort((a,b) => a.file.offset-b.file.offset);
    for (let i=0; i<files.length; i++) {
      const {file,name} = files[i];
      progress("Připravuji přílohu " + (i+1) + " z " + files.length + ".");
      const blob = await readFile(file);
      zip.add(name,new Uint8Array(await blob.arrayBuffer()));
    }
    const filename = safeName(String(payload.filename || "Podklady").replace(/\.zip$/i,"") + ".zip");
    const message = "Balíček je připraven. Přílohy: " + files.length + ". Chybějící kopie: " + index.missing +
      (index.shared ? ". Společné zdroje odkazem: " + index.shared : "") + ".";
    return {blob:zip.finish(),filename,result:{included:files.length,missing:index.missing,shared:index.shared,message}};
  }

  // Standalone file:// reports cannot silently read the neighbouring ZIP.
  // Read only its central directory, manifest and requested members.
  function parseCsv(value) {
    const records = [];
    let fields = [], part = "", quoted = false;
    for (let i=0; i<value.length; i++) {
      const ch = value[i];
      if (ch === '"') {
        if (quoted && value[i+1] === '"') { part += '"'; i++; }
        else quoted = !quoted;
      } else if (!quoted && (ch === ";" || ch === "\n")) {
        fields.push(part); part = "";
        if (ch === "\n") { records.push(fields); fields=[]; }
      } else if (ch !== "\r" || quoted) part += ch;
    }
    if (fields.length || part) records.push([...fields,part]);
    const headings = records.shift();
    return records.map(row => Object.fromEntries(headings.map((name,i) => [name,row[i] || ""])));
  }
  async function openLocal(archive) {
    const tail = new DataView(await archive.slice(-65557).arrayBuffer());
    let end = tail.byteLength-22;
    while (end>=0 && tail.getUint32(end,true)!==0x06054b50) end--;
    if (end<0 || tail.getUint32(end+4,true)!==0) throw new Error("Invalid ZIP directory");
    const count = tail.getUint16(end+10,true);
    const start = tail.getUint32(end+16,true);
    const size = tail.getUint32(end+12,true);
    if (size>16000000 || start+size>archive.size) throw new Error("Unsupported ZIP");
    const table = new DataView(await archive.slice(start,start+size).arrayBuffer());
    const files = Object.create(null);
    let cursor = 0;
    for (let i=0; i<count; i++) {
      if (table.getUint32(cursor,true)!==0x02014b50 || (table.getUint16(cursor+8,true)&1)) throw new Error("Invalid ZIP entry");
      const n = table.getUint16(cursor+28,true);
      const path = decoder.decode(new Uint8Array(table.buffer,cursor+46,n));
      if (Object.hasOwn(files,path)) throw new Error("Duplicate ZIP path");
      files[path]={offset:table.getUint32(cursor+42,true),method:table.getUint16(cursor+10,true),
        size:table.getUint32(cursor+24,true),compressed:table.getUint32(cursor+20,true),crc:table.getUint32(cursor+16,true)};
      cursor += 46+n+table.getUint16(cursor+30,true)+table.getUint16(cursor+32,true);
    }
    async function readFile(file) {
      if (!file || file.size>268435456 || file.offset>=start) throw new Error("Invalid source archive");
      const header = new DataView(await archive.slice(file.offset,file.offset+30).arrayBuffer());
      const pos = file.offset+30+header.getUint16(26,true)+header.getUint16(28,true);
      if (header.getUint32(0,true)!==0x04034b50 || pos+file.compressed>start) throw new Error("Invalid ZIP offset");
      let blob = archive.slice(pos,pos+file.compressed);
      if (file.method===8) blob = await new Response(blob.stream().pipeThrough(new DecompressionStream("deflate-raw"))).blob();
      else if (file.method!==0) throw new Error("Unsupported ZIP method");
      const bytes = new Uint8Array(await blob.arrayBuffer());
      if (bytes.length!==file.size || crc32(bytes)!==file.crc || (file.sha && await digest(bytes)!==file.sha)) {
        throw new Error("Source verification failed");
      }
      return blob;
    }
    const manifest = await readFile(files["Manifest.csv"]);
    const sources = parseCsv(decoder.decode(await manifest.arrayBuffer()));
    for (const row of sources) {
      const path = row["Soubor v archivu"];
      const file = files[path];
      if (!file || file.sha || !/^[a-f0-9]{64}$/i.test(row["SHA-256"]) || file.size!==Number(row["Bajtů"])) {
        throw new Error("Invalid manifest");
      }
      file.sha=row["SHA-256"].toLowerCase();
      file.name=row["Původní název"] || path.split("/").pop();
      file.source=row["URL zdroje"];
      if (/\.pdf$/i.test(path) && !/\.pdf$/i.test(file.name)) file.name += ".pdf";
    }
    const aliases = Object.create(null);
    const bySha = new Map(Object.entries(files).filter(([,v])=>v.sha).map(([k,v])=>[v.sha,k]));
    const report = document.getElementById("data");
    if (report) {
      for (const item of JSON.parse(report.textContent).manifest || []) {
        if (item.url && bySha.has(item.sha256)) aliases[item.url] = bySha.get(item.sha256);
      }
    }
    return {catalog:{files,aliases},readFile};
  }
  function localChoice(single=false) {
    return new Promise(resolve => {
      const dialog = document.createElement("dialog");
      dialog.className = "bundle-prompt";
      dialog.style.cssText = "width:min(27rem,92vw);box-sizing:border-box;padding:24px;border:1px solid #ced8de;background:white;color:#162c3c;border-radius:16px;box-shadow:0 18px 90px #071a3540;max-height:90vh";
      dialog.setAttribute("aria-label","Přílohy místního balíčku");
      dialog.innerHTML = '<h2 style="margin:0;font:650 21px/1.2 system-ui">Připojit originály dokladů</h2><p style="font:15px/1.5 system-ui;margin:14px 0 20px">Pro přiložení originálů vyberte stažený ZIP s listinami. Souhrn, CSV a přehled zdrojů můžete uložit i samostatně.</p><input hidden type="file" accept=".zip,application/zip">';
      const input = dialog.querySelector("input");
      let selected;
      function action(text,primary,handler) {
        const button = document.createElement("button");
        button.textContent=text;
        button.type="button";
        button.style.cssText="margin:8px 0 0;width:100%;padding:11px 12px;border:1px solid #cad6db;border-radius:8px;cursor:pointer;font:550 14px/1.4 system-ui;background:"+
          (primary ? "#133c45;color:white" : "white;color:#163740");
        button.addEventListener("click",handler);
        dialog.append(button);
      }
      if(single)dialog.querySelector("p").textContent="Vyberte archiv ZIP s doloženými listinami. Z archivu se otevře pouze zvolený doklad.";
      action("Vybrat ZIP s listinami",true,()=>input.click());
      if(!single)action("Stáhnout bez příloh",false,()=>{selected=null;dialog.close();});
      action("Zrušit",false,()=>dialog.close());
      input.addEventListener("change",()=>{ if (input.files[0]) { selected=input.files[0]; dialog.close(); } });
      dialog.addEventListener("close",()=>{dialog.remove();resolve(selected);},{once:true});
      document.body.append(dialog);
      dialog.showModal();
    });
  }
  function requestHost(type,payload,progress) {
    return new Promise((resolve,reject) => {
      const {port1,port2} = new MessageChannel();
      let timer;
      const expire = () => {
        port1.close();
        reject(new Error("Přenos podkladů trvá příliš dlouho. Zkuste stažení znovu."));
      };
      timer = setTimeout(expire,180000);
      port1.onmessage = ({data}) => {
        clearTimeout(timer);
        if (data.progress) {
          timer=setTimeout(expire,180000);
          progress?.(data.progress);
          return;
        }
        port1.close();
        if (data.error) reject(new Error(data.error));
        else resolve(data.result);
      };
      parent.postMessage({channel,type,payload},"*",[port2]);
    });
  }
  function saveLocal({blob,filename}) {
    const link=document.createElement("a");
    const url=URL.createObjectURL(blob);
    link.href=url;
    link.download=filename;
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(()=>URL.revokeObjectURL(url),120000);
  }
  function hosted() {
    return window !== parent && !!document.getElementById("vault-links");
  }
  let localArchive;
  document.addEventListener("click",async event=>{
    const anchor=event.target.closest?.("#cc-panel a[href]");
    const href=anchor?.getAttribute("href")||"";
    if(hosted()||!/^[-a-z0-9]+-dolozene-listiny\/(?!Pohledavky\/)/i.test(href))return;
    event.preventDefault();
    try {
      if(!localArchive){
        const zip=await localChoice(true);
        if(!zip)return;
        localArchive=await openLocal(zip);
      }
      const key=decodeURIComponent(href.slice(href.indexOf("/")+1));
      const entry=localArchive.catalog.files[key];
      if(!entry?.sha||(anchor.dataset.sha&&anchor.dataset.sha!==entry.sha))throw new Error("Missing file");
      saveLocal({blob:await localArchive.readFile(entry),filename:safeName(entry.name)});
    }catch{
      localArchive=null;
      window.alert("Doklad nelze ověřit. Vyberte prosím odpovídající archiv s listinami.");
    }
  });
  window.downloadCaseText = async (filename,text,mime) => {
    const payload={filename,text,mime};
    if (hosted()) return requestHost("text",payload);
    saveLocal(textFile(payload));
    return {message:"Soubor je připraven ke stažení."};
  };
  window.downloadCaseBundle = async (payload,progress=()=>{}) => {
    if (hosted()) return requestHost("bundle",payload,progress);
    const file = payload.sources.some(s=>!s?.shared) ? await localChoice() : null;
    if (file===undefined) return {cancelled:true,included:0,missing:0,message:"Stažení zrušeno."};
    try {
      progress("Připravuji souhrn a přehled zdrojů.");
      const local = file ? await openLocal(file) : {};
      const output = await createBundle(payload,local.catalog,local.readFile,progress);
      saveLocal(output);
      return output.result;
    } catch {
      throw new Error("Balíček se nepodařilo sestavit. Zkontrolujte, že jste vybrali původní archiv s listinami.");
    }
  };
  window.caseBundleTools = {channel,createBundle,textFile};
})();

(() => {
  "use strict";
  const el = id => document.getElementById(id);
  const form = el("login-form");
  const fields = el("login-fields");
  const password = el("password");
  const toggle = el("toggle-password");
  const lockButton = el("lock");
  const archiveButton = el("download-archive");
  const loginStatus = el("login-status");
  const downloadStatus = el("download-status");
  let frame = el("report-frame");
  const encoder = new TextEncoder();
  const decoder = new TextDecoder("utf-8", {fatal: true});
  const objectUrls = new Set();
  let generation = 0;
  let request = null;
  let session = null;
  let downloading = false;
  const views = new Map([
    ["#stavby","works"], ["#platby","accounts"], ["#prehled","home"], ["#rozpracovane","ongoing"],
    ["#lhuta","six"], ["#dotacni-zalohy","exact"], ["#revize-13","thirteen"],
    ...["#vymahani", "#pohledavky", "#odstoupeni", "#vratky-provizi", "#vyber", "#klienti",
        "#faktury-zakazek", "#stavebni-faktury-neprirazene", "#faktury-neprirazene",
        "#klienti-bez-faktury", "#doklady-stavebni-prace"].map(hash => [hash, hash])
  ]);
  function applyRequestedView() {
    const view = views.get(location.hash);
    if (session && view) frame.contentWindow.postMessage({channel:"case-view-navigation", view}, "*");
  }

  function showPassword(show) {
    password.type = show ? "text" : "password";
    if (!toggle) return;
    toggle.textContent = show ? "Skrýt" : "Zobrazit";
    toggle.setAttribute("aria-label", show ? "Skrýt heslo" : "Zobrazit heslo");
    toggle.setAttribute("aria-pressed", String(show));
  }
  function clearUrl(url) {
    URL.revokeObjectURL(url);
    objectUrls.delete(url);
  }
  function lock(focus = true) {
    generation++;
    request?.abort();
    request = null;
    session = null;
    downloading = false;
    for (const url of objectUrls) clearUrl(url);
    const clean = frame.cloneNode(false);
    clean.removeAttribute("srcdoc");
    frame.replaceWith(clean);
    frame = clean;
    password.value = "";
    showPassword(false);
    fields.disabled = false;
    document.body.dataset.state = "locked";
    form.removeAttribute("aria-busy");
    if (archiveButton) archiveButton.disabled = false;
    loginStatus.textContent = "";
    downloadStatus.textContent = "";
    if (focus) password.focus();
  }
  async function getBytes(path, signal) {
    const response = await fetch(path, {signal, cache: "no-store", credentials: "omit",
      mode: "same-origin", redirect: "error", referrerPolicy: "no-referrer"});
    if (!response.ok) throw new Error("Unreachable encrypted data");
    return new Uint8Array(await response.arrayBuffer());
  }
  function fromBase64(encoded) {
    return Uint8Array.from(atob(encoded), char => char.charCodeAt(0));
  }
  async function checkHash(bytes, expected) {
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
    const actual = Array.from(digest, char => char.toString(16).padStart(2, "0")).join("");
    if (actual !== expected) throw new Error("Digest mismatch");
  }
  async function catalog(pass, signal) {
    const raw = await getBytes("./v/index.bin", signal);
    if (raw.length < 48 || decoder.decode(raw.slice(0, 4)) !== "VLT1") throw new Error("Unknown envelope");
    let material;
    try {
      material = await crypto.subtle.importKey("raw", pass, "PBKDF2", false, ["deriveKey"]);
    } finally { pass.fill(0); }
    const key = await crypto.subtle.deriveKey({name: "PBKDF2", iterations: 650000,
      hash: "SHA-256", salt: raw.subarray(4, 20)}, material, {name: "AES-GCM", length: 256}, false, ["decrypt"]);
    const plain = new Uint8Array(await crypto.subtle.decrypt({name: "AES-GCM", iv: raw.subarray(20, 32),
      additionalData: raw.subarray(0, 20), tagLength: 128}, key, raw.subarray(32)));
    let result;
    try { result = JSON.parse(decoder.decode(plain)); } finally { plain.fill(0); }
    if (result.version !== 1 || !Array.isArray(result.objects) || !result.archive?.blocks
        || !result.report?.blocks || !result.files || !result.aliases) throw new Error("Unknown catalog");
    return result;
  }
  async function block(data, index, signal) {
    signal.throwIfAborted();
    const obj = data.objects[index];
    if (!obj || !/^[a-f0-9]{32}$/.test(obj.id)) throw new Error("Unknown object");
    const payload = await getBytes("./v/" + obj.id + ".bin", signal);
    if (payload.length !== obj.size + 16) throw new Error("Invalid encrypted length");
    const rawKey = fromBase64(obj.key);
    let key;
    try {
      key = await crypto.subtle.importKey("raw", rawKey, "AES-GCM", false, ["decrypt"]);
    } finally { rawKey.fill(0); }
    const bytes = new Uint8Array(await crypto.subtle.decrypt({name: "AES-GCM", iv: fromBase64(obj.iv),
      additionalData: encoder.encode("document-chunk-v1:" + obj.id), tagLength: 128}, key, payload));
    await checkHash(bytes, obj.sha);
    signal.throwIfAborted();
    return bytes;
  }
  async function expand(blob, format) {
    return new Response(blob.stream().pipeThrough(new DecompressionStream(format))).arrayBuffer();
  }
  async function showReport(event) {
    event.preventDefault();
    if (request || session) return;
    if (!password.value) {
      password.focus();
      return;
    }
    const serial = ++generation;
    request = new AbortController();
    const {signal} = request;
    const pass = encoder.encode(password.value);
    password.value = "";
    showPassword(false);
    fields.disabled = true;
    form.setAttribute("aria-busy", "true");
    loginStatus.textContent = "Ověřuji heslo a otevírám dokument.";
    try {
      const data = await catalog(pass, signal);
      const compressed = [];
      for (const index of data.report.blocks) compressed.push(await block(data, index, signal));
      const html = await expand(new Blob(compressed), "gzip");
      await checkHash(html, data.report.sha);
      if (serial !== generation) return;
      session = data;
      frame.addEventListener("load", () => {
        if (session === data) applyRequestedView();
      }, {once:true});
      frame.srcdoc = decoder.decode(html);
      document.body.dataset.state = "unlocked";
      downloadStatus.textContent = "";
      loginStatus.textContent = "";
      lockButton.focus();
    } catch (error) {
      if (serial === generation) {
        loginStatus.textContent = "Dokument se nepodařilo otevřít. Zkontrolujte heslo a připojení.";
        fields.disabled = false;
        password.focus();
      }
    } finally {
      pass.fill(0);
      if (serial === generation) {
        form.removeAttribute("aria-busy");
        request = null;
      }
    }
  }
  async function archiveBlob(data, signal) {
    const parts = [];
    const total = data.archive.blocks.length;
    for (let i = 0; i < total; i++) {
      downloadStatus.textContent = "Připravuji archiv · " + (i + 1) + " z " + total;
      parts.push(new Blob([await block(data, data.archive.blocks[i], signal)]));
    }
    const blob = new Blob(parts, {type: "application/zip"});
    if (blob.size !== data.archive.size) throw new Error("Archive length mismatch");
    return blob;
  }
  async function fileBlob(data, file, signal, readBlock) {
    const archive = data.archive;
    const start = file.offset, end = start + file.compressed;
    if (start < 0 || end > archive.size) throw new Error("Invalid file range");
    const parts = [];
    for (let i = Math.floor(start / archive.blockSize); i * archive.blockSize < end; i++) {
      const bytes = readBlock ? await readBlock(archive.blocks[i]) : await block(data, archive.blocks[i], signal);
      const offset = i * archive.blockSize;
      parts.push(bytes.subarray(Math.max(0, start - offset), Math.min(bytes.length, end - offset)));
    }
    const blob = new Blob(parts);
    let plain;
    if (file.method === 0) plain = await blob.arrayBuffer();
    else if (file.method === 8) plain = await expand(blob, "deflate-raw");
    else throw new Error("Unknown compression");
    if (plain.byteLength !== file.size) throw new Error("File length mismatch");
    await checkHash(plain, file.sha);
    const pdf = /\.pdf$/i.test(file.name) && plain.byteLength >= 5
      && String.fromCharCode(...new Uint8Array(plain, 0, 5)) === "%PDF-";
    return new Blob([plain], {type: pdf ? "application/pdf" : "application/octet-stream"});
  }
  function save(blob, name) {
    const url = URL.createObjectURL(blob);
    objectUrls.add(url);
    const a = document.createElement("a");
    a.href = url;
    a.download = String(name).split(/[\\/]/).pop() || "soubor";
    document.body.append(a);
    a.click();
    a.remove();
    window.setTimeout(() => clearUrl(url), 120000);
  }
  async function download(type, path) {
    if (!session || downloading) return;
    const data = session;
    let file;
    if (type !== "archive") {
      if (type === "alias") path = Object.hasOwn(data.aliases, path) ? data.aliases[path] : "";
      if (typeof path !== "string" || !Object.hasOwn(data.files, path)) {
        downloadStatus.textContent = "Pro tuto místní cestu se v archivu nepodařilo dohledat soubor.";
        return;
      }
      file = data.files[path];
    }
    downloading = true;
    request = new AbortController();
    const {signal} = request;
    if (archiveButton) archiveButton.disabled = true;
    downloadStatus.textContent = "Připravuji soubor ke stažení.";
    try {
      const blob = file ? await fileBlob(data, file, signal) : await archiveBlob(data, signal);
      signal.throwIfAborted();
      if (session !== data) return;
      save(blob, file ? file.name : data.archive.name);
      downloadStatus.textContent = "Soubor je připraven ke stažení.";
    } catch (error) {
      if (session === data) downloadStatus.textContent = "Stažení se nezdařilo. Zkuste to znovu.";
    } finally {
      if (session === data) {
        downloading = false;
        request = null;
        if (archiveButton) archiveButton.disabled = false;
      }
    }
  }
  async function downloadSelection(item, port) {
    if (downloading) {
      port.postMessage({error:"Probíhá jiné stahování. Po jeho dokončení zkuste výběr znovu."});
      port.close();
      return;
    }
    const data = session;
    const controller = new AbortController();
    const {signal} = controller;
    downloading = true;
    request = controller;
    if (archiveButton) archiveButton.disabled = true;
    const progress = message => {
      signal.throwIfAborted();
      downloadStatus.textContent = message;
      port.postMessage({progress:message});
    };
    // The writer reads files in archive order. Reuse a verified block for
    // neighbouring originals, and release it as soon as the next block starts.
    let cachedIndex = -1;
    let cached = null;
    async function readBlock(index) {
      signal.throwIfAborted();
      if (cachedIndex !== index) {
        cached = await block(data,index,signal);
        cachedIndex = index;
      }
      return cached;
    }
    try {
      progress("Připravuji podklady ke stažení.");
      const output = item.type === "text"
        ? window.caseBundleTools.textFile(item.payload)
        : await window.caseBundleTools.createBundle(item.payload,data,
            file => fileBlob(data,file,signal,readBlock),progress);
      signal.throwIfAborted();
      if (session !== data) return;
      save(output.blob,output.filename);
      const result = output.result || {message:"Soubor je připraven ke stažení."};
      downloadStatus.textContent = result.message;
      port.postMessage({result});
    } catch {
      if (session === data) {
        downloadStatus.textContent = "Stažení se nezdařilo. Zkontrolujte připojení a zkuste výběr znovu.";
        port.postMessage({error:downloadStatus.textContent});
      }
    } finally {
      port.close();
      cached = null;
      if (session === data) {
        downloading = false;
        request = null;
        if (archiveButton) archiveButton.disabled = false;
      }
    }
  }
  form.addEventListener("submit", showReport);
  toggle?.addEventListener("click", () => showPassword(password.type === "password"));
  lockButton.addEventListener("click", () => lock());
  archiveButton?.addEventListener("click", () => download("archive"));
  window.addEventListener("message", event => {
    if (!session || event.source !== frame.contentWindow || event.origin !== "null") return;
    const item = event.data;
    if (item?.channel === "document-download-v1" && ["archive", "file", "alias"].includes(item.type)) {
      download(item.type, item.path);
    } else if (item?.channel === window.caseBundleTools?.channel && event.ports.length === 1 &&
               ["text","bundle"].includes(item.type) && item.payload) {
      downloadSelection(item,event.ports[0]);
    }
  });
  window.addEventListener("pagehide", () => lock(false));
  window.addEventListener("hashchange", applyRequestedView);
  if (!globalThis.crypto?.subtle || !globalThis.DecompressionStream) {
    loginStatus.textContent = "Otevřete tuto stránku v aktuálním prohlížeči přes zabezpečené připojení.";
  } else {
    fields.disabled = false;
  }
})();
