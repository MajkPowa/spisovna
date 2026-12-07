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
    ...["#faktury-zakazek", "#stavebni-faktury-neprirazene", "#faktury-neprirazene",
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
  async function fileBlob(data, file, signal) {
    const archive = data.archive;
    const start = file.offset, end = start + file.compressed;
    if (start < 0 || end > archive.size) throw new Error("Invalid file range");
    const parts = [];
    for (let i = Math.floor(start / archive.blockSize); i * archive.blockSize < end; i++) {
      const bytes = await block(data, archive.blocks[i], signal);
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
  form.addEventListener("submit", showReport);
  toggle?.addEventListener("click", () => showPassword(password.type === "password"));
  lockButton.addEventListener("click", () => lock());
  archiveButton?.addEventListener("click", () => download("archive"));
  window.addEventListener("message", event => {
    if (!session || event.source !== frame.contentWindow || event.origin !== "null") return;
    const item = event.data;
    if (item?.channel === "document-download-v1" && ["archive", "file", "alias"].includes(item.type)) {
      download(item.type, item.path);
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
