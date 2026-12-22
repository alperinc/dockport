"use strict";
// Dockport UI. Reads only the local service API; all values come from real data.

const $ = (s, r = document) => r.querySelector(s);
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };

const fmtBytes = (b) => {
  if (!b) return "0 B";
  const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0;
  while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; }
  return (i ? b.toFixed(b < 10 ? 1 : 0) : b) + " " + u[i];
};
const fmtTime = (s) => new Date(s).toLocaleTimeString("tr-TR", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
const fmtDateTime = (s) => new Date(s).toLocaleString("tr-TR", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" });
const QTYPE = { 1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS" };
const isLoop = (ep) => /^(127\.|\[::1\]|::1)/.test(ep);
const remoteOf = (f) => f.remote;
// svchost connections carry the Windows services of the host process.
const appName = (p) => p.service ? (p.name === "(servis)" ? "Servis: " + p.service : p.name + " · " + p.service) : (p.name || "(bilinmiyor)");

async function api(path) {
  const r = await fetch(path, { cache: "no-store" });
  if (!r.ok) throw new Error(r.status + " " + (await r.text()));
  return r.json();
}

// ---------- firewall writes ----------
// The desktop app injects window.DOCKPORT_TOKEN; a plain browser has none and
// stays read-only (the service rejects writes without the token).
const TOKEN = typeof window.DOCKPORT_TOKEN === "string" ? window.DOCKPORT_TOKEN : "";
async function send(method, path, body) {
  const r = await fetch(path, { method, cache: "no-store", headers: { "Content-Type": "application/json", "X-Dockport-Token": TOKEN }, body: body === undefined ? undefined : JSON.stringify(body) });
  const t = await r.text();
  let j = null; try { j = JSON.parse(t); } catch (_) { /* plain text */ }
  if (!r.ok) throw new Error((j && j.error) || t || r.status);
  return j;
}
let toastTimer = null;
function toast(msg, undo) {
  const t = $("#toast"); $("#toast-t").textContent = msg; $("#toast-undo").hidden = !undo; t.hidden = false;
  clearTimeout(toastTimer); toastTimer = setTimeout(() => { t.hidden = true; }, undo ? 8000 : 4000);
}
async function act(fn, okMsg, undo) {
  try { await fn(); toast(okMsg, undo); } catch (e) { toast("Hata: " + e.message); }
  if (current === "firewall") viewFirewall().catch(() => {});
  if (current === "overview") viewOverview().catch(() => {});
  refreshGlobal().catch(() => {});
}
let fwRules = [], lastFw = null;
async function loadFwRules() { try { fwRules = (await api("/api/v1/firewall")).rules || []; } catch (_) { fwRules = []; } }
const blockedApp = (path) => path && fwRules.find((r) => r.kind === "app" && r.target.toLowerCase() === path.toLowerCase());
const blockedDomain = (d) => fwRules.find((r) => r.kind === "domain" && (d === r.target || d.endsWith("." + r.target)));
function blockButton(label, onClick) {
  const b = el("button", "ghost small needs-token", label); b.type = "button"; b.disabled = !TOKEN; b.addEventListener("click", onClick); return b;
}

// ---------- service status ----------
let lastStatus = null;
async function refreshStatus() {
  const box = $("#svc"), txt = $("#svc-text");
  try {
    const s = await api("/api/v1/status");
    let rate = "";
    if (lastStatus) {
      const dt = (s.uptimeSec - lastStatus.uptimeSec) || 1;
      rate = " · " + Math.round((s.netEvents - lastStatus.netEvents) / dt) + " olay/sn";
    }
    lastStatus = s;
    box.className = "sb-v svc ok"; txt.textContent = "Servis çalışıyor" + rate;
    return s;
  } catch (e) {
    box.className = "sb-v svc err"; txt.textContent = "Servise ulaşılamıyor";
    throw e;
  }
}

// ---------- table helper ----------
function fillTable(tbody, rows, cols, emptyText) {
  const frag = document.createDocumentFragment();
  if (!rows.length) {
    const tr = el("tr"), td = el("td", "empty", emptyText || "Kayıt yok");
    td.colSpan = cols.length; tr.append(td); frag.append(tr);
  }
  for (const r of rows) {
    const tr = el("tr");
    for (const c of cols) {
      const td = el("td", c.cls);
      const v = c.render(r);
      if (v instanceof Node) td.append(v); else td.textContent = v == null ? "" : v;
      if (c.title) td.title = c.title(r);
      tr.append(td);
    }
    frag.append(tr);
  }
  tbody.replaceChildren(frag);
}
const appCell = (p) => { const d = el("div", "app"); d.append(el("span", null, appName(p))); d.append(el("small", null, "PID " + p.pid)); return d; };
const dirTag = (d) => el("span", "tag " + d, d === "in" ? "Gelen" : "Giden");
// ---------- intel helpers ----------
const regionNames = (() => { try { return new Intl.DisplayNames(["tr"], { type: "region" }); } catch (_) { return null; } })();
const countryName = (cc) => { if (!cc) return ""; try { return (regionNames && regionNames.of(cc)) || cc; } catch (_) { return cc; } };
const CAT = { ads: "Reklam", telemetry: "Telemetri", malware: "Zararlı", phishing: "Oltalama" };
function listTags(lists) {
  const s = el("span", "ltags");
  for (const l of lists || []) s.append(el("span", "ltag " + l, CAT[l] || l));
  return s;
}
function domainCell(domain, lists) {
  if (!domain) return "–";
  const d = el("span", "dcell"); d.append(el("span", "dn", domain));
  if (lists && lists.length) d.append(listTags(lists));
  return d;
}
function geoCell(f) {
  if (!f.country && !f.asn) return el("span", "muted", isLoop(f.remote) || /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|\[?fe80)/i.test(f.remote) ? "Yerel ağ" : "–");
  const d = el("div", "app"); d.append(el("span", null, countryName(f.country) || "–"));
  if (f.asn) d.append(el("small", null, "AS" + f.asn + " " + (f.org || "")));
  return d;
}
const geoTitle = (f) => [f.country, f.asn ? "AS" + f.asn : "", f.org].filter(Boolean).join(" · ");

// ---------- overview ----------
const blockDomain = (d) => act(() => send("POST", "/api/v1/firewall/rules", { kind: "domain", target: d, direction: "out" }), d + " engellendi", true);
async function viewOverview() {
  renderChart();
  const [flows, usage, dns, blocked, hits] = await Promise.all([
    api("/api/v1/connections"), api("/api/v1/usage?since=24h"), api("/api/v1/dns?limit=10"),
    api("/api/v1/firewall/blocked?since=1h").catch(() => []), api("/api/v1/intel/hits?since=24h").catch(() => []), loadFwRules(),
  ]);
  const ext = flows.filter((f) => !isLoop(remoteOf(f)));
  $("#ov-live").textContent = ext.length;
  $("#ov-live-sub").textContent = ext.filter((f) => f.direction === "out").length + " giden · " + ext.filter((f) => f.direction === "in").length + " gelen";
  // per application: open connections now + 24 h traffic
  const apps = new Map();
  const key = (p) => (p.path || p.name) + "|" + (p.service || "");
  for (const f of ext) {
    const k = key(f.process);
    if (!apps.has(k)) apps.set(k, { name: appName(f.process), path: f.process.path, svc: f.process.service, open: 0, bytes: 0 });
    apps.get(k).open++;
  }
  for (const u of usage) { const a = apps.get(key(u)); if (a) a.bytes = u.bytesRecv + u.bytesSent; }
  $("#ov-apps").textContent = apps.size;
  ensureMeta([...apps.values()].map((a) => a.path));
  $("#ov-recv").textContent = fmtBytes(usage.reduce((a, u) => a + u.bytesRecv, 0));
  $("#ov-sent").textContent = "alınan · " + fmtBytes(usage.reduce((a, u) => a + u.bytesSent, 0)) + " gönderilen";
  const nb = blocked.reduce((a, b) => a + b.count, 0);
  $("#ov-blocked").textContent = nb; $("#ov-blocked").classList.toggle("on", nb > 0);
  $("#ov-blocked-sub").textContent = blocked.length ? blocked[0].name + (blocked[0].ruleId ? " · Kural " + blocked[0].ruleId : " · Sor modu") : (globalState.fw && globalState.fw.enabled ? "engellenen yok" : "güvenlik duvarı kapalı");

  const live = [...apps.values()].sort((a, b) => b.open - a.open || b.bytes - a.bytes).slice(0, 7), maxOpen = Math.max(1, ...live.map((a) => a.open));
  const ul = $("#ov-top"); ul.replaceChildren();
  if (!live.length) ul.append(el("li", "muted", "Şu anda dış bağlantı yok"));
  for (const a of live) {
    const li = el("li"), r = el("div", "r"), n = el("a", "n", friendly(a.name, a.path, a.svc)), v = el("span", "v"); n.href = appHref(a.path, a.name, a.svc);
    n.title = a.path || "";
    v.append(el("strong", null, String(a.open)), el("small", null, " · " + fmtBytes(a.bytes)));
    const b = el("div", "b"), s = el("span"); s.style.width = Math.max(3, (a.open / maxOpen) * 100) + "%"; b.append(s);
    r.append(n, v); li.append(r, b); ul.append(li);
  }

  // recent decisions: blocked attempts first, then newest external connections
  const rows = blocked.slice(0, 3).map((b) => ({ app: b.name, path: b.path, svc: "", target: b.domain || b.remote, geo: [b.country, b.org].filter(Boolean).join(" · "), verdict: b.reason, bad: true }));
  for (const f of [...ext].sort((a, b) => (a.started < b.started ? 1 : -1)).slice(0, 7 - rows.length)) {
    rows.push({ app: appName(f.process), path: f.process.path, svc: f.process.service, target: f.domain || f.remote, geo: [f.country, f.org].filter(Boolean).join(" · "),
      verdict: f.verdict || (globalState.fw && globalState.fw.enabled ? "" : "İzleniyor · duvar kapalı"), bad: /engelle/i.test(f.verdict || "") });
  }
  fillTable($("#ov-dec tbody"), rows, [
    { render: (r) => { const a = el("a", "applink", r.app); a.href = appHref(r.path, r.app, r.svc); return a; }, title: (r) => r.path || "" },
    { render: (r) => r.target || "–", title: (r) => r.target || "" },
    { render: (r) => r.geo || "–" },
    { render: (r) => el("span", "chip" + (r.bad ? " bad" : ""), (r.verdict || "–").replace(/^Kural (\d+): Uygulama .*?\(/, "Kural $1 (")), title: (r) => r.verdict || "" },
  ], "Henüz bağlantı yok");

  // attention: blocked attempts and list hits
  const att = $("#ov-att"); att.replaceChildren();
  for (const b of blocked.slice(0, 2)) {
    const li = el("li"), body = el("div", "ab");
    body.append(el("strong", null, b.name), document.createTextNode(" engellendi"), el("small", null, [b.domain || b.remote, b.ruleId ? "Kural " + b.ruleId : "Sor modu", fmtTime(b.last)].join(" · ")));
    li.append(el("span", "ad"), body); att.append(li);
  }
  for (const h of hits.slice(0, 3)) {
    const li = el("li"), body = el("div", "ab");
    body.append(el("strong", null, (h.apps || [])[0] || "Bir uygulama"), document.createTextNode(" " + (h.categories || []).map((c) => (CAT[c] || c).toLowerCase()).join("/") + " listesindeki bir domaini sordu"), el("small", null, h.domain + " · " + h.count + "×"));
    li.append(el("span", "ad warn"), body);
    if (blockedDomain(h.domain)) li.append(el("span", "chip bad", "Engelli"));
    else { const btn = blockButton("Engelle", () => { if (confirm(h.domain + " ve alt domainleri engellensin mi?")) blockDomain(h.domain).then(viewOverview); }); li.append(btn); }
    att.append(li);
  }
  if (!att.children.length) att.append(el("li", "muted", "Dikkat gerektiren bir şey yok"));

  const dl = $("#ov-dns"); dl.replaceChildren();
  if (!dns.length) dl.append(el("li", "muted", "Henüz sorgu yok"));
  for (const d of dns) {
    const li = el("li"); li.append(el("span", "t", fmtTime(d.time)), el("span", "d", d.domain), el("span", "a", appName(d.process)));
    dl.append(li);
  }
  const cc = new Map();
  for (const f of ext) if (f.country) cc.set(f.country, (cc.get(f.country) || 0) + 1);
  const top2 = [...cc].sort((a, b) => b[1] - a[1]).slice(0, 7), max2 = Math.max(1, ...top2.map((x) => x[1]));
  const oc = $("#ov-countries"); oc.replaceChildren();
  if (!top2.length) oc.append(el("li", "muted", "Dış bağlantı yok"));
  for (const [c, n] of top2) {
    const li = el("li"), b = el("div", "b"), s = el("span");
    s.style.width = Math.max(2, (n / max2) * 100) + "%"; b.append(s);
    li.append(el("span", "n", countryName(c)), el("span", "v", n + " bağlantı"), b); oc.append(li);
  }
  $("#ov-updated").textContent = "Güncellendi " + fmtTime(Date.now());
}

// ---------- global state: status bar, floating controls, overview switches ----------
const globalState = { fw: null, ask: null, intel: null, paused: false };
async function refreshGlobal() {
  const [fw, ask, intel] = await Promise.all([api("/api/v1/firewall").catch(() => null), api("/api/v1/firewall/ask").catch(() => null), api("/api/v1/intel").catch(() => null)]);
  Object.assign(globalState, { fw, ask, intel });
  const fwOn = !!(fw && fw.enabled), askOn = !!(ask && ask.enabled);
  $("#sb-mode").textContent = !fw ? "Bağlantı yok" : askOn && fwOn ? "Sor modu açık" : fwOn ? "Güvenlik duvarı açık" : "Kapalı";
  $("#sb-sub").textContent = !fw ? "Servise ulaşılamıyor" : fwOn ? (askOn ? "Kuralı olmayan programlar size sorulur" : "Kurallarınız uygulanıyor")
    : TOKEN ? "Güvenlik duvarını açmak için güç düğmesine basın" : "Yalnızca izleme · salt okunur görünüm";
  $("#sb-rules").textContent = fw ? (fw.rules || []).filter((r) => r.enabled).length + " kural · " + (fw.filters || 0) + " WFP filtresi" : "–";
  $("#sb-lists").textContent = intel ? intel.domains.toLocaleString("tr-TR") + " domain" + (intel.lastCheck ? " · " + fmtDateTime(intel.lastCheck) : "") : "–";
  const setPressed = (sel, v) => { const b = $(sel); b.setAttribute("aria-pressed", String(v)); };
  setPressed("#pl-fw", fwOn); setPressed("#pl-ask", askOn && fwOn);
  $("#pl-fw").title = fwOn ? "Güvenlik duvarını kapat" : "Güvenlik duvarını aç";
  $("#pl-ask").title = askOn ? "Sor modunu kapat" : "Sor modunu aç";
  $("#ov-sw-fw").setAttribute("aria-checked", String(fwOn));
  $("#ov-sw-ask").setAttribute("aria-checked", String(askOn));
  $("#ov-mode-dot").className = "mdot" + (fwOn ? (askOn ? " ask" : " on") : "");
  $("#ov-mode-t").textContent = fwOn ? (askOn ? "Sor modu" : "Koruma açık") : "Yalnızca izleme";
  $("#ov-mode-s").textContent = fwOn ? (askOn ? "Bilinmeyen programlar size sorulur" : (fw.rules || []).filter((r) => r.enabled).length + " kural uygulanıyor") : "Hiçbir bağlantı engellenmiyor";
  document.querySelectorAll(".pill .needs-token, .ovside .needs-token").forEach((e) => { e.disabled = !TOKEN; });
  const n = ask ? (ask.prompts || []).length : 0, link = document.querySelector('nav a[data-route="firewall"]');
  let b = link.querySelector(".nbadge");
  if (!b) { b = el("span", "nbadge"); link.append(b); }
  b.textContent = n; b.hidden = !n; b.title = n + " uygulama izin bekliyor";
}
function setFirewall(on) {
  if (!on && !confirm("Güvenlik duvarı kapatılsın mı? Kurallar silinmez, yalnızca uygulanmaz.")) return Promise.resolve();
  return act(() => send("POST", "/api/v1/firewall/enabled", { enabled: on }), on ? "Güvenlik duvarı açıldı" : "Güvenlik duvarı kapatıldı", true).then(refreshGlobal);
}
function setAsk(on) {
  if (on && !confirm("Sor modu açılsın mı?\n\nŞu anda ve son 7 günde internete çıkan uygulamalara izin kuralı eklenir; diğer uygulamaların internet bağlantısı durdurulur ve size sorulur. Yerel ağ etkilenmez. Güvenlik duvarı kapalıysa açılır.")) return Promise.resolve();
  const p = on && !(globalState.fw && globalState.fw.enabled) ? send("POST", "/api/v1/firewall/enabled", { enabled: true }) : Promise.resolve();
  return act(() => p.then(() => send("POST", "/api/v1/firewall/ask", { enabled: on, seed: true })), on ? "Sor modu açıldı" : "Sor modu kapatıldı", true).then(refreshGlobal);
}

// ---------- lists ----------
const KINDTXT = { "geo-country": "Ülke veritabanı", "geo-asn": "ASN veritabanı", list: "Domain listesi" };
async function viewLists() {
  const [s, hits] = await Promise.all([
    api("/api/v1/intel"),
    api("/api/v1/intel/hits?since=" + $("#ls-since").value + ($("#ls-cat").value ? "&category=" + $("#ls-cat").value : "")),
  ]);
  $("#ls-ro").hidden = !!TOKEN;
  document.querySelectorAll("#view-lists .needs-token").forEach((e) => { e.disabled = !TOKEN || s.updating; });
  $("#ls-auto").checked = s.autoUpdate;
  $("#ls-update").textContent = s.updating ? "Güncelleniyor…" : "Şimdi güncelle";
  $("#ls-state-t").textContent = s.domains.toLocaleString("tr-TR") + " domain yüklü";
  $("#ls-state-s").textContent = [
    s.lastCheck ? "Son kontrol " + fmtDateTime(s.lastCheck) + (s.lastResult ? " · " + s.lastResult : "") : "Henüz güncelleme yapılmadı (kurulumla gelen veriler)",
    s.autoUpdate && s.nextCheck ? "sonraki " + fmtDateTime(s.nextCheck) : "otomatik güncelleme kapalı",
  ].join(" · ");
  fillTable($("#ls-files tbody"), s.files, [
    { render: (f) => { const d = el("div", "app"); d.append(el("span", null, f.source.name)); d.append(el("small", null, f.source.homepage)); return d; } },
    { render: (f) => f.source.category ? CAT[f.source.category] : KINDTXT[f.source.kind] },
    { render: (f) => f.items.toLocaleString("tr-TR"), cls: "num" },
    { render: (f) => ({ bundled: "Kurulumla gelen", downloaded: "İndirilen", missing: "Yok" })[f.origin] },
    { render: (f) => { const t = f.fetched && !f.fetched.startsWith("0001") ? f.fetched : f.built; return t && !t.startsWith("0001") ? fmtDateTime(t) : "–"; } },
    { render: (f) => f.source.license },
    { render: (f) => f.lastError ? el("span", "st err", "Hata") : el("span", "st", "Hazır"), title: (f) => f.lastError || "" },
  ]);
  $("#ls-count").textContent = hits.length + " domain";
  fillTable($("#ls-hits tbody"), hits, [
    { render: (h) => h.domain, cls: "mono" },
    { render: (h) => listTags(h.categories) },
    { render: (h) => h.count, cls: "num" },
    { render: (h) => (h.apps || []).join(", "), title: (h) => (h.apps || []).join("\n") },
    { render: (h) => blockButton("Engelle", () => { if (confirm(h.domain + " ve alt domainleri engellensin mi?")) act(() => send("POST", "/api/v1/firewall/rules", { kind: "domain", target: h.domain, direction: "out" }), h.domain + " engellendi", true); }) },
  ], "Bu aralıkta listelerde olan bir domain sorgulanmadı");
}

// ---------- verdicts, blocked attempts, activity chart ----------
function verdictCell(f) {
  const v = f.verdict || "";
  if (!v) return el("span", "muted", "–");
  const blocks = /engelle|yalnızca yerel ağ \(|izin bekliyor/i.test(v) && !/yerel adres serbest/.test(v);
  return el("span", "verdict" + (blocks ? " bad" : ""), v.replace(/^Kural (\d+): Uygulama .*?\(/, "Kural $1 (").replace(/^Kural (\d+): (Domain|IP) /, "Kural $1: "));
}
async function renderBlocked(fwOn) {
  const rows = await api("/api/v1/firewall/blocked?since=1h").catch(() => []);
  $("#bl-count").textContent = rows.length ? rows.reduce((a, b) => a + b.count, 0) + " deneme" : "";
  fillTable($("#bl-table tbody"), rows.slice(0, 300), [
    { render: (b) => fmtTime(b.last) },
    { render: (b) => b.name, title: (b) => b.path || "" },
    { render: (b) => { const d = el("div", "app"); d.append(el("span", "mono", b.remote || "–")); if (b.domain) d.append(el("small", null, b.domain)); return d; } },
    { render: geoCell, title: geoTitle },
    { render: (b) => b.count, cls: "num" },
    { render: (b) => el("span", "verdict bad", b.reason) },
  ], fwOn ? "Son bir saatte Dockport hiçbir bağlantıyı engellemedi" : "Güvenlik duvarı kapalı: engelleme yok");
}
const SVGNS = "http://www.w3.org/2000/svg";
const svgEl = (tag, attrs) => { const e = document.createElementNS(SVGNS, tag); for (const k in attrs) e.setAttribute(k, attrs[k]); return e; };
// drawActivity draws stacked bars (connections + blocked) for a.allowed / a.blocked buckets.
function drawActivity(box, tipEl, a, label, tfmt) {
  tfmt = tfmt || fmtTime;
  const n = a.allowed.length, W = Math.max(320, box.clientWidth || 720), H = 150, padL = 34, padB = 20, plotH = H - padB - 6, step = (W - padL) / n, bw = Math.max(1, step - 2);
  const tot = a.allowed.map((v, i) => v + a.blocked[i]);
  let max = Math.max(4, ...tot); const mag = Math.pow(10, Math.floor(Math.log10(max))); max = Math.ceil(max / mag) * mag;
  const y = (v) => 6 + plotH - (v / max) * plotH;
  const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}`, class: "chartsvg" });
  for (const t of [0, max / 2, max]) {
    svg.append(svgEl("line", { x1: padL, x2: W, y1: y(t), y2: y(t), class: "grid" }));
    const lb = svgEl("text", { x: padL - 6, y: y(t) + 4, class: "ax", "text-anchor": "end" }); lb.textContent = Math.round(t); svg.append(lb);
  }
  const start = new Date(a.start).getTime(), bs = a.bucketSeconds * 1000, every = Math.max(1, Math.round(n / 5));
  for (let i = 0; i < n; i++) {
    const x = padL + i * step + 1;
    if (a.allowed[i]) svg.append(svgEl("rect", { x, width: bw, y: y(a.allowed[i]), height: Math.max(1, y(0) - y(a.allowed[i])), rx: 2, class: "ok" }));
    if (a.blocked[i]) { const top = y(tot[i]), h = Math.max(1, y(a.allowed[i]) - top - (a.allowed[i] ? 2 : 0)); svg.append(svgEl("rect", { x, width: bw, y: top, height: h, rx: 2, class: "bad" })); }
    if (i % every === 0) { const lb = svgEl("text", { x: x, y: H - 4, class: "ax" }); lb.textContent = tfmt(new Date(start + i * bs)); svg.append(lb); }
    const hit = svgEl("rect", { x: padL + i * step, width: step, y: 0, height: H - padB, class: "hit" });
    hit.addEventListener("mouseenter", () => {
      const t0 = new Date(start + i * bs);
      tipEl.textContent = tfmt(t0) + " – " + tfmt(new Date(t0.getTime() + bs)) + " · " + a.allowed[i] + " bağlantı · " + a.blocked[i] + " engellenen";
      tipEl.hidden = false; tipEl.style.left = Math.min(W - 280, Math.max(0, padL + i * step)) + "px";
    });
    hit.addEventListener("mouseleave", () => { tipEl.hidden = true; });
    svg.append(hit);
  }
  svg.append(svgEl("line", { x1: padL, x2: W, y1: y(0), y2: y(0), class: "base" }));
  box.setAttribute("aria-label", label + ": " + a.allowed.reduce((s, v) => s + v, 0) + " bağlantı, " + a.blocked.reduce((s, v) => s + v, 0) + " engellenen deneme");
  box.replaceChildren(svg);
}
async function renderChart() {
  const a = await api("/api/v1/activity?minutes=10").catch(() => null);
  const box = $("#ov-chart"); if (!a) { box.replaceChildren(el("p", "muted", "Veri alınamadı")); return; }
  drawActivity(box, $("#ov-tip"), a, "Son 10 dakika");
}

// ---------- network activity (connections) ----------
const SCOPES = { live: { t: "Açık bağlantılar", ms: 10 * 60e3 }, "10m": { t: "Son 10 dakika", ms: 10 * 60e3 }, "1h": { t: "Son 1 saat", ms: 3600e3 }, "24h": { t: "Son 24 saat", ms: 86400e3 }, "168h": { t: "Son 7 gün", ms: 7 * 86400e3 } };
const FACETS = { verdict: "Karar", org: "Sağlayıcı", country: "Ülke", domain: "Domain", app: "Uygulama", proto: "Protokol", dir: "Yön" };
const PAGE = 50;
const cn = { scope: "live", paused: false, data: [], fetched: 0, f: {}, group: "", sort: "new", page: 0, open: new Set() };
for (const k in FACETS) cn.f[k] = new Set();
const SLD2 = new Set(["co", "com", "org", "net", "gov", "edu", "ac", "gen", "bel", "k12"]);
function baseDomain(d) {
  if (!d || /^[\d.:[\]]+$/.test(d)) return d || "";
  const p = d.split(".");
  if (p.length <= 2) return d;
  const n = p.length >= 3 && p[p.length - 1].length === 2 && SLD2.has(p[p.length - 2]) ? 3 : 2;
  return p.slice(-n).join(".");
}
const ipOf = (ep) => (ep || "").replace(/:\d+$/, "").replace(/^\[|\]$/g, "");
const portOf = (ep) => { const m = /:(\d+)$/.exec(ep || ""); return m ? m[1] : ""; };
function relTime(t) {
  const s = Math.max(0, (Date.now() - new Date(t).getTime()) / 1000);
  if (s < 60) return Math.round(s) + " sn önce";
  if (s < 3600) return Math.round(s / 60) + " dk önce";
  if (s < 86400) return Math.round(s / 3600) + " sa önce";
  return Math.round(s / 86400) + " gün önce";
}
function rowFromFlow(f, live) {
  const fwOn = globalState.fw && globalState.fw.enabled;
  const verdict = f.verdict || (live ? (fwOn ? "İzin verildi" : "İzleniyor · duvar kapalı") : "Bağlantı kuruldu");
  return { key: "f" + (f.id || f.started + f.local + f.remote), kind: "flow", app: appName(f.process), path: f.process.path || "", svc: f.process.service || "", pid: f.process.pid,
    domain: f.domain || "", base: baseDomain(f.domain), remote: f.remote, ip: ipOf(f.remote), port: portOf(f.remote), local: f.local,
    proto: f.protocol, dir: f.direction, country: f.country || "", org: f.org || "", asn: f.asn || 0, lists: f.lists || [],
    time: f.started, ended: f.ended, sent: f.bytesSent || 0, recv: f.bytesRecv || 0, verdict, blocked: /engelle/i.test(f.verdict || ""), count: 1, source: f.source };
}
function rowFromBlocked(b) {
  return { key: "b" + b.time + b.remote + b.name, kind: "blocked", app: b.name, path: b.path || "", pid: 0, domain: b.domain || "", base: baseDomain(b.domain),
    remote: b.remote || "", ip: ipOf(b.remote), port: portOf(b.remote), local: "", proto: b.protocol, dir: "out", country: b.country || "", org: b.org || "", asn: b.asn || 0,
    lists: [], time: b.time, ended: b.last, sent: 0, recv: 0, verdict: b.reason, blocked: true, count: b.count, ruleId: b.ruleId };
}
async function viewConnections() {
  if (cn.paused) return;
  if (document.querySelector(".dd[open], .na-act[open]") || (document.activeElement && document.activeElement.closest && document.activeElement.closest(".na-act"))) return; // do not rebuild under an open menu
  const live = cn.scope === "live";
  if (!live && Date.now() - cn.fetched < 15000 && cn.data.length) { renderConnections(); return; }
  const since = live ? "1h" : cn.scope;
  const [flows, hist, blocked] = await Promise.all([
    api("/api/v1/connections"),
    live ? Promise.resolve([]) : api("/api/v1/history/connections?limit=10000&since=" + since),
    api("/api/v1/firewall/blocked?since=" + since).catch(() => []), loadFwRules(),
  ]);
  const rows = [], seen = new Set();
  if (live) for (const f of flows) rows.push(rowFromFlow(f, true));
  else {
    const liveById = new Map(flows.filter((f) => f.id).map((f) => [f.id, f]));
    for (const h of hist) { seen.add(h.id); const l = liveById.get(h.id); rows.push(rowFromFlow(l ? { ...h, verdict: l.verdict } : h, !!l)); }
    for (const f of flows) if (!f.id || !seen.has(f.id)) rows.push(rowFromFlow(f, true));
  }
  for (const b of blocked) rows.push(rowFromBlocked(b));
  cn.data = rows; cn.fetched = Date.now(); cn.capped = hist.length >= 10000;
  renderConnections();
}
const facetVal = {
  verdict: (r) => (r.blocked ? "Engellendi" : "İzin verildi"), org: (r) => r.org || "(bilinmiyor)", country: (r) => r.country ? countryName(r.country) : (isLan(r.ip) ? "Yerel ağ" : "(bilinmiyor)"),
  domain: (r) => r.base || (devAt(r.ip) ? devName(devAt(r.ip)) + " · " + r.ip : "(domain yok)"), app: (r) => r.app, proto: (r) => r.proto, dir: (r) => r.dir,
};
const isLan = (ip) => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|fe80|fc|fd|127\.|::1$)/i.test(ip || "");
function textOf(r) { const dev = devAt(r.ip); return ((dev ? devName(dev) + " " : "") + r.app + " " + r.path + " " + r.domain + " " + r.remote + " " + r.local + " " + countryName(r.country) + " " + r.country + " " + r.org + " AS" + r.asn + " " + r.verdict + " " + r.lists.map((l) => CAT[l]).join(" ")).toLowerCase(); }
function filtered(except) {
  const q = $("#cn-q").value.trim().toLowerCase(), hideLoop = $("#cn-loop").checked, hideScan = $("#cn-scan").checked;
  return cn.data.filter((r) => {
    if (hideLoop && /^(127\.|::1$)/.test(r.ip)) return false;
    if (hideScan && isScanRow(r)) return false;
    for (const k in cn.f) if (k !== except && cn.f[k].size && !cn.f[k].has(facetVal[k](r))) return false;
    return !q || textOf(r).includes(q);
  });
}
const SORTS = {
  new: (a, b) => (a.time < b.time ? 1 : -1), old: (a, b) => (a.time > b.time ? 1 : -1), bytes: (a, b) => (b.sent + b.recv) - (a.sent + a.recv),
  app: (a, b) => a.app.localeCompare(b.app, "tr"), domain: (a, b) => (a.base || "~").localeCompare(b.base || "~", "tr"),
};
function renderFacetMenus() {
  for (const d of document.querySelectorAll(".na-filters .dd[data-f]")) {
    const f = d.dataset.f; if (f === "more") { d.classList.toggle("on", cn.f.proto.size + cn.f.dir.size > 0 || !$("#cn-loop").checked || !$("#cn-scan").checked); continue; }
    d.classList.toggle("on", cn.f[f].size > 0);
    d.querySelector("summary").textContent = FACETS[f] + (cn.f[f].size ? " · " + cn.f[f].size : "");
    if (!d.open) continue;
    const counts = new Map();
    for (const r of filtered(f)) { const v = facetVal[f](r); counts.set(v, (counts.get(v) || 0) + 1); }
    for (const v of cn.f[f]) if (!counts.has(v)) counts.set(v, 0);
    const m = d.querySelector(".ddm"), qv = (m.querySelector("input[type=search]") || {}).value || "";
    m.replaceChildren();
    if (counts.size > 10) {
      const s = el("input"); s.type = "search"; s.placeholder = FACETS[f] + " ara"; s.value = qv; s.setAttribute("aria-label", FACETS[f] + " ara");
      s.addEventListener("input", () => renderFacetMenus()); m.append(s);
      setTimeout(() => { if (document.activeElement === document.body) s.focus(); }, 0);
    }
    const opts = [...counts].filter(([v]) => !qv || v.toLowerCase().includes(qv.toLowerCase())).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0], "tr")).slice(0, 200);
    for (const [v, n] of opts) {
      const l = el("label", "ddo"), c = el("input"); c.type = "checkbox"; c.checked = cn.f[f].has(v);
      c.addEventListener("change", () => { c.checked ? cn.f[f].add(v) : cn.f[f].delete(v); cn.page = 0; renderConnections(); });
      l.append(c, el("span", "dv", v), el("span", "dn", String(n))); m.append(l);
    }
    if (!opts.length) m.append(el("div", "muted", "Seçenek yok"));
  }
  document.querySelectorAll('.na-filters input[data-f]').forEach((c) => { c.checked = cn.f[c.dataset.f].has(c.value); });
}
function renderChips() {
  const box = $("#na-chips"); box.replaceChildren();
  let any = false;
  for (const k in cn.f) for (const v of cn.f[k]) {
    any = true;
    const b = el("button", "fchip"); b.type = "button"; b.setAttribute("aria-label", FACETS[k] + " süzgecini kaldır: " + v);
    b.append(el("span", "fk", FACETS[k] + ":"), document.createTextNode(" " + (k === "dir" ? (v === "in" ? "Gelen" : "Giden") : k === "proto" ? v.toUpperCase() : v) + " ×"));
    b.addEventListener("click", () => { cn.f[k].delete(v); cn.page = 0; renderConnections(); });
    box.append(b);
  }
  if (any) { const c = el("button", "linkbtn", "Tümünü temizle"); c.type = "button"; c.addEventListener("click", () => { for (const k in cn.f) cn.f[k].clear(); cn.page = 0; renderConnections(); }); box.append(c); }
}
function renderNAChart(rows) {
  const box = $("#na-chart");
  const sc = SCOPES[cn.scope];
  $("#na-chart-t").textContent = "Bağlantılar · " + (cn.scope === "live" ? "açık bağlantıların başlangıcı, son 10 dakika" : sc.t.toLowerCase());
  const n = 60, end = Date.now(), start = end - sc.ms, bs = sc.ms / n;
  const a = { start: new Date(start).toISOString(), bucketSeconds: bs / 1000, allowed: new Array(n).fill(0), blocked: new Array(n).fill(0) };
  for (const r of rows) {
    const i = Math.floor((new Date(r.time).getTime() - start) / bs);
    if (i >= 0 && i < n) { if (r.kind === "blocked") a.blocked[i] += r.count; else a.allowed[i]++; }
  }
  const tf = sc.ms > 86400e3 ? (d) => d.toLocaleString("tr-TR", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" }) : sc.ms > 3600e3 ? (d) => d.toLocaleTimeString("tr-TR", { hour: "2-digit", minute: "2-digit" }) : fmtTime;
  drawActivity(box, $("#na-tip"), a, sc.t, tf);
}
function domainNode(r) {
  const d = el("span", "na-dom");
  if (!r.domain) { const dev = devAt(r.ip); if (dev) d.append(el("strong", null, devName(dev)), el("span", "sub mono", "\u00a0· " + r.ip)); else d.append(el("span", "mono", r.ip || "–")); return d; }
  const sub = r.domain.slice(0, Math.max(0, r.domain.length - r.base.length));
  if (sub) d.append(el("span", "sub", sub));
  d.append(el("strong", null, r.base));
  if (r.lists.length) d.append(listTags(r.lists));
  return d;
}
function actionMenu(r) {
  const m = el("details", "na-act"), s = el("summary"); s.setAttribute("aria-label", "Eylemler"); s.textContent = "⋯"; m.append(s);
  const box = el("div", "ddm right");
  const add = (label, fn, ok) => { const b = el("button", "ddb", label); b.type = "button"; b.disabled = !ok; b.addEventListener("click", () => { m.open = false; fn(); }); box.append(b); };
  const canApp = !!r.path && !/\\windows\\(system32|syswow64)\\(svchost|lsass|services|wininit|csrss|smss|winlogon|spoolsv)\.exe$/i.test(r.path);
  add("Uygulamayı engelle", () => { if (confirm(r.app + " uygulamasının internet erişimi kesilsin mi?\n\n" + r.path)) act(() => send("POST", "/api/v1/firewall/rules", { kind: "app", target: r.path, direction: "out" }), r.app + " engellendi", true).then(() => { cn.fetched = 0; viewConnections(); }); }, TOKEN && canApp && !blockedApp(r.path));
  add("Yalnızca yerel ağa izin ver", () => act(() => send("POST", "/api/v1/firewall/rules", { kind: "app", target: r.path, action: "lan-only", direction: "out" }), r.app + " yalnızca yerel ağa bağlanabilir", true), TOKEN && canApp && !blockedApp(r.path));
  add(r.base ? r.base + " ve alt domainlerini engelle" : "Domaini engelle", () => { if (confirm(r.base + " ve alt domainleri engellensin mi?")) blockDomain(r.base); }, TOKEN && !!r.base && !blockedDomain(r.base));
  add(r.ip ? r.ip + " adresini engelle" : "IP adresini engelle", () => { if (confirm(r.ip + " adresi engellensin mi?")) act(() => send("POST", "/api/v1/firewall/rules", { kind: "ip", target: r.ip, direction: "both" }), r.ip + " engellendi", true); }, TOKEN && !!r.ip && !isLan(r.ip));
  const goNA = () => { cn.page = 0; if (current === "connections") renderConnections(); else { cn.fetched = 0; location.hash = "#/connections"; } };
  add("Uygulama sayfasını aç", () => { location.hash = appHref(r.path, r.app, r.svc); }, current !== "app");
  add("Bu uygulamaya göre süz", () => { cn.f.app.add(r.app); goNA(); }, true);
  if (r.base) add("Bu domaine göre süz", () => { cn.f.domain.add(r.base); goNA(); }, true);
  add("Kopyala (domain / IP)", () => navigator.clipboard && navigator.clipboard.writeText(r.domain || r.ip).then(() => toast("Kopyalandı")), true);
  if (!TOKEN) box.append(el("div", "muted ddnote", "Kural eklemek için Dockport uygulamasını kullanın"));
  m.append(box);
  return m;
}
function detailNode(r) {
  const dl = el("dl", "kv na-det");
  const add = (k, v) => { if (v !== "" && v != null) dl.append(el("dt", null, k), el("dd", null, String(v))); };
  add("Program", r.path || r.app); add("PID", r.pid || "");
  add("Domain", r.domain); add("Uzak uç", r.remote); if (devAt(r.ip)) add("Cihaz", devName(devAt(r.ip)) + " · son taramaya göre"); add("Yerel uç", r.local);
  add("Protokol / yön", (r.proto || "").toUpperCase() + " · " + (r.dir === "in" ? "gelen" : "giden"));
  add("Konum", [countryName(r.country), r.asn ? "AS" + r.asn : "", r.org].filter(Boolean).join(" · "));
  add(r.kind === "blocked" ? "İlk deneme" : "Başladı", fmtDateTime(r.time));
  if (r.kind === "blocked") add("Deneme", r.count + " kez · son " + fmtDateTime(r.ended));
  else add("Bitti", r.ended ? fmtDateTime(r.ended) : "açık");
  if (r.kind === "flow") add("Veri", "↓ " + fmtBytes(r.recv) + " · ↑ " + fmtBytes(r.sent));
  add("Karar", r.verdict);
  if (r.lists.length) add("Listeler", r.lists.map((l) => CAT[l] || l).join(", "));
  if (r.source === "table") add("Not", "Dockport başlamadan önce açılmış bağlantı");
  return dl;
}
function rowNode(r, o) {
  o = o || { open: cn.open, onToggle: (k) => { cn.open.has(k) ? cn.open.delete(k) : cn.open.add(k); renderConnections(); } };
  const open = o.open.has(r.key);
  const w = el("div", "na-row" + (open ? " open" : "")); w.setAttribute("role", "listitem");
  const t = el("button", "na-main"); t.type = "button"; t.setAttribute("aria-expanded", String(open));
  t.append(el("span", "chev", "›"), el("span", "sdot" + (r.blocked ? " bad" : "")), domainNode(r),
    el("span", "na-cc", r.country || (isLan(r.ip) ? "LAN" : "")),
    el("span", "na-app", r.app),
    el("span", "na-rem mono", (r.dir === "in" ? "↙ " : "↗ ") + (r.domain ? r.ip + (r.port ? ":" + r.port : "") : (r.proto || "").toUpperCase() + (r.port ? " :" + r.port : ""))),
    el("span", "na-time", (r.kind === "blocked" ? "engellendi " : r.ended ? "bitti " : "açık · ") + relTime(r.kind === "blocked" ? r.ended : r.time)),
    el("span", "chip" + (r.blocked ? " bad" : ""), (r.count > 1 ? r.count + "× · " : "") + (r.verdict || "").replace(/^Kural (\d+): Uygulama .*?\(/, "Kural $1 (")));
  t.lastChild.title = r.verdict || ""; t.children[4].title = r.path || "";
  t.addEventListener("click", () => o.onToggle(r.key));
  w.append(t, actionMenu(r));
  if (open) w.append(detailNode(r));
  return w;
}
function groupNode(key, rows, o) {
  const grp = o ? ad.group : cn.group;
  o = o || { id: "g:" + cn.group + ":" + key, open: cn.open, onToggle: (k) => { cn.open.has(k) ? cn.open.delete(k) : cn.open.add(k); renderConnections(); } };
  const id = o.id, open = o.open.has(id);
  const blocked = rows.filter((r) => r.blocked).reduce((a, r) => a + r.count, 0), apps = new Set(rows.map((r) => r.app)), bytes = rows.reduce((a, r) => a + r.sent + r.recv, 0);
  const w = el("div", "na-row grp" + (open ? " open" : "")); w.setAttribute("role", "listitem");
  const t = el("button", "na-main"); t.type = "button"; t.setAttribute("aria-expanded", String(open));
  t.append(el("span", "chev", "›"), el("span", "sdot" + (blocked ? " bad" : "")), el("strong", "na-gk", key),
    el("span", "na-gs", rows.length + " bağlantı"), el("span", "na-gs", id.startsWith("a:") ? new Set(rows.map((r) => r.ip).filter(Boolean)).size + " IP" : grp === "app" ? new Set(rows.map((r) => r.base).filter(Boolean)).size + " domain" : apps.size + " uygulama"),
    el("span", "na-gs", fmtBytes(bytes)), el("span", "chip" + (blocked ? " bad" : ""), blocked ? blocked + " engellenen" : "engel yok"));
  t.addEventListener("click", () => o.onToggle(id));
  w.append(t);
  if (open) { const inner = el("div", "na-inner"); for (const r of rows.slice(0, 100)) inner.append(rowNode(r, o)); if (rows.length > 100) inner.append(el("div", "muted na-more", "İlk 100 gösteriliyor · daha dar süzün")); w.append(inner); }
  return w;
}
function renderPager(box, pages) {
  box.replaceChildren();
  if (pages <= 1) return;
  const btn = (label, p, cur) => { const b = el("button", "pg" + (cur ? " cur" : ""), label); b.type = "button"; b.disabled = p < 0 || p >= pages; if (cur) b.setAttribute("aria-current", "page"); b.addEventListener("click", () => { cn.page = p; renderConnections(); $("#na-list").scrollIntoView({ block: "start" }); }); return b; };
  box.append(btn("‹ Önceki", cn.page - 1));
  const shown = new Set([0, pages - 1, cn.page - 1, cn.page, cn.page + 1].filter((p) => p >= 0 && p < pages));
  let last = -1;
  for (const p of [...shown].sort((a, b) => a - b)) { if (p - last > 1) box.append(el("span", "muted", "…")); box.append(btn(String(p + 1), p, p === cn.page)); last = p; }
  box.append(btn("Sonraki ›", cn.page + 1));
}
const scanNote = () => { const n = $("#cn-scan").checked ? cn.data.filter(isScanRow).length : 0; return n ? " · " + n + " cihaz taraması kaydı gizli" : ""; };
const capNote = () => scanNote() + (cn.capped && cn.scope !== "live" ? " · bu aralıktaki en yeni 10.000 bağlantı yüklendi" : "");
function renderConnections() {
  document.querySelectorAll("#na-scope button").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.s === cn.scope)));
  const rows = filtered().sort(SORTS[cn.sort]);
  renderChips(); renderFacetMenus(); renderNAChart(rows);
  $("#na-sub").textContent = SCOPES[cn.scope].t + (cn.paused ? " · duraklatıldı" : "");
  const live = cn.scope === "live", fmt = (f) => live ? "/api/v1/export/live?format=" + f : "/api/v1/export/connections?since=" + cn.scope + "&limit=10000&format=" + f;
  $("#na-csv").href = fmt("csv"); $("#na-json").href = fmt("json");
  const list = $("#na-list"); list.replaceChildren();
  let items;
  if (cn.group) {
    const g = new Map();
    for (const r of rows) { const k = facetVal[cn.group](r); if (!g.has(k)) g.set(k, []); g.get(k).push(r); }
    items = [...g].sort((a, b) => b[1].length - a[1].length);
    $("#cn-count").textContent = items.length + " grup · " + rows.length + " / " + cn.data.length + " kayıt" + capNote();
  } else {
    items = rows;
    $("#cn-count").textContent = rows.length + " sonuç · toplam " + cn.data.length + " kayıt" + capNote();
  }
  const pages = Math.max(1, Math.ceil(items.length / PAGE)); if (cn.page >= pages) cn.page = pages - 1;
  const slice = items.slice(cn.page * PAGE, cn.page * PAGE + PAGE);
  const frag = document.createDocumentFragment();
  for (const it of slice) frag.append(cn.group ? groupNode(it[0], it[1]) : rowNode(it));
  if (!slice.length) frag.append(el("div", "empty", cn.data.length ? "Süzgeçlerle eşleşen kayıt yok" : "Bu aralıkta kayıt yok"));
  list.append(frag);
  renderPager($("#na-pager"), pages); renderPager($("#na-pager2"), pages);
}

// ---------- apps ----------
const SYS_EXE = /\\windows\\(system32|syswow64)\\(svchost|lsass|services|wininit|csrss|smss|winlogon|spoolsv)\.exe$/i;
const appKey = (path, name, svc) => (path || name || "") + "|" + (svc || "");
const appHref = (path, name, svc) => "#/app/" + encodeURIComponent(appKey(path, name, svc));
const appRule = (path) => path && fwRules.find((r) => r.kind === "app" && r.target.toLowerCase() === path.toLowerCase());
const RULE_LABEL = { block: "Engelli", "lan-only": "Yalnızca yerel ağ", allow: "İzinli" };
// Display names and icons come from the executable itself (version resource, icon resource) via the local service.
const appMeta = new Map(), metaPending = new Set();
function friendly(name, path, svc) {
  if (svc) return name.replace(/^svchost\.exe · /, "Servis: ");
  if (name === "(bilinmiyor)") return "Diğer bağlantılar";
  if (name === "(erişim yok)") return "Diğer bağlantılar · süreç açılamadı";
  if (name === "System" && !path) return "Windows çekirdeği (System)";
  const i = path && appMeta.get(path.toLowerCase());
  return (i && i.title) || name;
}
async function ensureMeta(paths) {
  const need = [...new Set(paths.filter((p) => p && /\.(exe|dll)$/i.test(p) && !appMeta.has(p.toLowerCase()) && !metaPending.has(p.toLowerCase())))].slice(0, 200);
  if (!need.length) return;
  need.forEach((p) => metaPending.add(p.toLowerCase()));
  try {
    const res = await api("/api/v1/appinfo?" + need.map((p) => "path=" + encodeURIComponent(p)).join("&"));
    for (const i of res) appMeta.set(i.path.toLowerCase(), i);
  } catch (_) { need.forEach((p) => appMeta.set(p.toLowerCase(), { path: p })); } // no retry loop; names stay as file names
  need.forEach((p) => metaPending.delete(p.toLowerCase()));
  if (views[current]) views[current][0]().catch(() => {});
}
function avatar(name, big, path, svc) {
  const s = el("span", "avatar" + (big ? " big" : ""));
  s.setAttribute("aria-hidden", "true");
  const letter = () => { s.classList.remove("img"); s.replaceChildren(); s.textContent = (name || "?").replace(/^Servis: /, "").charAt(0).toUpperCase(); };
  if (path && !svc && /\.exe$/i.test(path)) {
    const img = el("img"); img.alt = ""; img.width = big ? 40 : 24; img.height = big ? 40 : 24;
    img.addEventListener("error", letter, { once: true });
    img.src = "/api/v1/icon?path=" + encodeURIComponent(path);
    s.classList.add("img"); s.append(img);
  } else letter();
  return s;
}
const ap = { set: "active", h10: [], h10At: 0 };
async function viewApps() {
  const fresh = Date.now() - ap.h10At > 15000;
  const [flows, usage, week, dns, blocked, h10] = await Promise.all([api("/api/v1/connections"), api("/api/v1/usage?since=24h"), api("/api/v1/usage?since=168h"),
    api("/api/v1/dns?limit=2000").catch(() => []), api("/api/v1/firewall/blocked?since=10m").catch(() => []),
    fresh ? api("/api/v1/history/connections?since=10m&limit=10000").catch(() => null) : Promise.resolve(null), loadFwRules()]);
  if (h10) { ap.h10 = h10; ap.h10At = Date.now(); }
  const m = new Map();
  const get = (name, path, svc) => { const k = appKey(path, name, svc); if (!m.has(k)) m.set(k, { name, path, svc, live: 0, ext: 0, loop: 0, recent: 0, remotes: new Set(), recv: 0, sent: 0, conns: 0, seen7: false }); return m.get(k); };
  const touch = (a, remote) => { if (isLoop(remote || "")) a.loop++; else a.ext++; };
  const liveIds = new Set();
  for (const f of flows) {
    const a = get(appName(f.process), f.process.path, f.process.service); a.live++; touch(a, f.remote); liveIds.add(f.id);
    if (!isLoop(f.remote)) a.remotes.add(ipOf(f.remote));
  }
  for (const f of ap.h10) if (!liveIds.has(f.id)) { const a = get(appName(f.process), f.process.path, f.process.service); a.recent++; touch(a, f.remote); }
  const cut = Date.now() - 600e3;
  for (const d of dns) if (new Date(d.time).getTime() >= cut) { const a = get(appName(d.process), d.process.path, d.process.service); a.recent++; a.ext++; }
  for (const b of blocked) { const a = get(b.name, b.path, ""); a.recent += b.count; a.ext++; a.blocked = (a.blocked || 0) + b.count; }
  for (const u of usage) { const a = get(appName(u), u.path, u.service); a.recv += u.bytesRecv; a.sent += u.bytesSent; a.conns += u.connections; }
  for (const u of week) get(appName(u), u.path, u.service).seen7 = true;
  for (const r of fwRules) if (r.kind === "app" && ![...m.values()].some((a) => a.path && a.path.toLowerCase() === r.target.toLowerCase())) get(r.target.split("\\").pop(), r.target, "");
  const all = [...m.values()];
  ensureMeta(all.map((a) => a.path));
  for (const a of all) { a.rule = appRule(a.path); a.title = friendly(a.name, a.path, a.svc); a.act = a.live + a.recent; }
  const sets = { active: all.filter((a) => a.act > 0), rules: all.filter((a) => a.rule), all: all.filter((a) => a.seen7 || a.act) };
  for (const k in sets) $("#ap-n-" + k).textContent = sets[k].length;
  document.querySelectorAll("#ap-seg button").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.s === ap.set)));
  const q = $("#ap-q").value.trim().toLowerCase();
  const rows = sets[ap.set].filter((a) => !q || (a.title + " " + a.name + " " + a.path).toLowerCase().includes(q))
    .sort((a, b) => b.act - a.act || (b.recv + b.sent) - (a.recv + a.sent) || a.title.localeCompare(b.title, "tr"));
  $("#ap-sub").textContent = rows.length + " uygulama";
  const maxAct = Math.max(1, ...rows.map((a) => a.act));
  const grid = $("#ap-grid"); grid.replaceChildren();
  for (const a of rows) {
    const c = el("a", "apcard"); c.href = appHref(a.path, a.name, a.svc); c.setAttribute("role", "listitem");
    const top = el("div", "apc-top"), tx = el("div", "apc-tx");
    const exe = a.path ? a.path.split("\\").pop() : a.name;
    tx.append(el("strong", null, a.title), el("small", null, a.title !== a.name ? (a.svc ? "svchost.exe" : exe) : a.path ? a.path.replace(/\\[^\\]+$/, "") : "Sistem"));
    c.title = a.path || a.name;
    top.append(avatar(a.title, false, a.path, a.svc), tx);
    if (a.rule) top.append(el("span", "chip" + (a.rule.action === "allow" ? "" : " bad"), a.rule.enabled ? RULE_LABEL[a.rule.action] : "Kural kapalı"));
    else if (a.blocked) top.append(el("span", "chip bad", a.blocked + " engel"));
    else if (a.act && !a.ext) top.append(el("span", "chip", "Yalnızca yerel"));
    else if (a.path && SYS_EXE.test(a.path)) top.append(el("span", "chip", "Sistem"));
    const meta = el("div", "apc-meta");
    meta.append(el("span", null, a.live + " açık"), el("span", null, a.act + " · 10 dk"), el("span", null, fmtBytes(a.recv + a.sent) + " · 24 sa"));
    const b = el("div", "apc-bar"), s = el("span"); s.style.width = (a.act ? Math.max(4, (a.act / maxAct) * 100) : 0) + "%"; b.append(s);
    c.append(top, meta, b); grid.append(c);
  }
  if (!rows.length) grid.append(el("div", "empty", q ? "Aramayla eşleşen uygulama yok" : ap.set === "rules" ? "Henüz uygulama kuralı yok" : "Uygulama yok"));
}

// ---------- app detail ----------
const ad = { key: "", scope: "live", group: "domain", rows: [], open: new Set(), fetched: 0, fetchedScope: "" };
function adMatch(p) { return appKey(p.path, appName(p), p.service) === ad.key || appKey(p.path, p.name, p.service) === ad.key; }
async function viewApp() {
  const [path, svc] = [ad.key.slice(0, ad.key.lastIndexOf("|")), ad.key.slice(ad.key.lastIndexOf("|") + 1)];
  const isPath = path.includes("\\");
  const needHist = ad.scope !== "live" && (Date.now() - ad.fetched > 15000 || ad.fetchedScope !== ad.scope);
  const [flows, usage, blocked, hist, day] = await Promise.all([
    api("/api/v1/connections"), api("/api/v1/usage?since=24h"), api("/api/v1/firewall/blocked?since=24h").catch(() => []),
    needHist ? api("/api/v1/history/connections?limit=10000&since=" + ad.scope + "&q=" + encodeURIComponent(isPath ? path : path)) : Promise.resolve(null),
    Date.now() - ad.fetched > 15000 ? api("/api/v1/history/connections?limit=10000&since=24h&q=" + encodeURIComponent(path)).catch(() => null) : Promise.resolve(null),
    loadFwRules(),
  ]);
  const mine = flows.filter((f) => adMatch(f.process) && !isLoop(f.remote));
  const u = usage.find((x) => appKey(x.path, appName(x), x.service) === ad.key || appKey(x.path, x.name, x.service) === ad.key);
  const name = mine.length ? appName(mine[0].process) : u ? appName(u) : (isPath ? path.split("\\").pop() : path);
  ensureMeta([path]);
  const title = friendly(name, path, svc), info = appMeta.get(path.toLowerCase());
  const myBlocked = blocked.filter((b) => (isPath ? (b.path || "").toLowerCase() === path.toLowerCase() : b.name === name));
  $("#ad-crumb").textContent = title; $("#ad-name").textContent = title;
  if (ad.avKey !== ad.key + title) { ad.avKey = ad.key + title; $("#ad-av").replaceWith(Object.assign(avatar(title, true, path, svc), { id: "ad-av" })); }
  $("#ad-exe").textContent = [isPath ? path.split("\\").pop() : name, info && info.company].filter(Boolean).join(" · ");
  $("#ad-path").textContent = isPath ? path : "–"; $("#ad-svc").textContent = svc || "–";
  $("#ad-open").textContent = mine.length + " bağlantı";
  $("#ad-hist").textContent = "Son 30 gün tutulur";
  if (day) ad.day = day.filter((f) => adMatch(f.process));
  const d = ad.day || [];
  $("#ad-conns").textContent = u ? u.connections : d.length;
  const nb = myBlocked.reduce((a, b) => a + b.count, 0);
  $("#ad-blk").textContent = nb; $("#ad-blk").classList.toggle("bad", nb > 0);
  $("#ad-recv").textContent = fmtBytes(u ? u.bytesRecv : 0); $("#ad-sent").textContent = fmtBytes(u ? u.bytesSent : 0);
  $("#ad-na").onclick = () => { for (const k in cn.f) cn.f[k].clear(); cn.f.app.add(name); cn.scope = ad.scope === "live" ? "live" : ad.scope; cn.fetched = 0; cn.page = 0; };

  // access setting
  const rule = isPath ? appRule(path) : null, sys = isPath && SYS_EXE.test(path);
  const cur = rule ? rule.action : "none";
  const fwOn = globalState.fw && globalState.fw.enabled, askOn = globalState.ask && globalState.ask.enabled;
  $("#ad-acc-def").textContent = !fwOn ? "Şu an: güvenlik duvarı kapalı, her şeye izin" : askOn ? "Şu an: Sor modu, kuralı olmayan program sorulur" : "Şu an: izin ver (kural yok)";
  document.querySelectorAll('#ad-access input').forEach((i) => { i.checked = i.value === cur; i.disabled = !TOKEN || !isPath || sys; });
  $("#ad-acc-note").textContent = !isPath ? "Bu kayıt bir program dosyasına bağlı değil; kural eklenemez." : sys ? "Windows çekirdek bileşeni: kilitlenmeyi önlemek için Dockport bu programa kural koymaz." :
    !TOKEN ? "Ayarı değiştirmek için Başlat menüsündeki Dockport uygulamasını kullanın." : rule && !rule.enabled ? "Kural şu an kapalı (Güvenlik duvarı sayfasından açılabilir)." : rule ? "Kural " + rule.id + " · " + (rule.filters || 0) + " WFP filtresi" + (fwOn ? "" : " · güvenlik duvarı kapalı olduğu için uygulanmıyor") : "";

  // top destinations (24 h)
  const tops = new Map();
  for (const f of d) { const k = baseDomain(f.domain) || ipOf(f.remote); tops.set(k, (tops.get(k) || 0) + 1); }
  for (const f of mine) if (!d.some((x) => x.id === f.id)) { const k = baseDomain(f.domain) || ipOf(f.remote); tops.set(k, (tops.get(k) || 0) + 1); }
  const t = [...tops].sort((a, b) => b[1] - a[1]).slice(0, 8), mx = Math.max(1, ...t.map((x) => x[1]));
  const ul = $("#ad-top"); ul.replaceChildren();
  if (!t.length) ul.append(el("li", "muted", "Kayıt yok"));
  for (const [k, n] of t) { const li = el("li"), b = el("div", "b"), s = el("span"); s.style.width = Math.max(3, (n / mx) * 100) + "%"; b.append(s); li.append(el("span", "n", k), el("span", "v", n + " bağlantı"), b); ul.append(li); }
  const bl = $("#ad-blocked"); bl.replaceChildren();
  for (const b of myBlocked.slice(0, 5)) {
    const li = el("li"), body = el("div", "ab");
    body.append(el("strong", null, b.domain || b.remote), el("small", null, [b.count + "×", b.ruleId ? "Kural " + b.ruleId : "Sor modu", fmtTime(b.last)].join(" · ")));
    li.append(el("span", "ad"), body); bl.append(li);
  }
  if (!myBlocked.length) bl.append(el("li", "muted", fwOn ? "Engellenen deneme yok" : "Güvenlik duvarı kapalı"));

  // connections
  if (hist) { ad.hist = hist.filter((f) => adMatch(f.process)); ad.fetchedScope = ad.scope; }
  if (day || hist) ad.fetched = Date.now();
  const rows = [];
  if (ad.scope === "live") for (const f of mine) rows.push(rowFromFlow(f, true));
  else {
    const live = new Map(mine.map((f) => [f.id, f])), seen = new Set();
    for (const h of ad.hist || []) { seen.add(h.id); const l = live.get(h.id); rows.push(rowFromFlow(l ? { ...h, verdict: l.verdict } : h, !!l)); }
    for (const f of mine) if (!seen.has(f.id)) rows.push(rowFromFlow(f, true));
  }
  for (const b of myBlocked) if (ad.scope !== "live" || Date.now() - new Date(b.last).getTime() < 600e3) rows.push(rowFromBlocked(b));
  rows.sort(SORTS.new);
  ad.rows = rows;
  renderAppList();
}
function renderAppList() {
  document.querySelectorAll("#ad-scope button").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.s === ad.scope)));
  const rows = ad.rows, list = $("#ad-list"); list.replaceChildren();
  const toggle = (k) => { ad.open.has(k) ? ad.open.delete(k) : ad.open.add(k); renderAppList(); };
  const opts = { open: ad.open, onToggle: toggle };
  if (ad.group) {
    const g = new Map();
    for (const r of rows) { const k = facetVal[ad.group](r); if (!g.has(k)) g.set(k, []); g.get(k).push(r); }
    const items = [...g].sort((a, b) => b[1].length - a[1].length);
    $("#ad-ccount").textContent = items.length + " grup · " + rows.length + " kayıt";
    for (const [k, rs] of items.slice(0, 100)) list.append(groupNode(k, rs, Object.assign({ id: "a:" + ad.group + ":" + k }, opts)));
  } else {
    $("#ad-ccount").textContent = rows.length + " kayıt";
    for (const r of rows.slice(0, 200)) list.append(rowNode(r, opts));
  }
  if (!rows.length) list.append(el("div", "empty", ad.scope === "live" ? "Şu anda açık bağlantısı yok" : "Bu aralıkta kayıt yok"));
}
async function setAccess(v) {
  const path = ad.key.slice(0, ad.key.lastIndexOf("|")), rule = appRule(path), name = $("#ad-name").textContent;
  if (v === (rule ? rule.action : "none")) return;
  if (v === "block" && !confirm(name + " uygulamasının tüm giden bağlantıları kesilsin mi?\n\n" + path + "\n\nAçık bağlantıları da kapatılır. \"Son değişikliği geri al\" ile geri alınabilir.")) { viewApp(); return; }
  const msg = { none: name + " genel davranışa döndü", allow: name + " için izin kuralı eklendi", "lan-only": name + " yalnızca yerel ağa bağlanabilir", block: name + " engellendi" }[v];
  await act(() => (v === "none" ? send("DELETE", "/api/v1/firewall/rules/" + rule.id)
    : rule ? send("PATCH", "/api/v1/firewall/rules/" + rule.id, { action: v, enabled: true })
      : send("POST", "/api/v1/firewall/rules", { kind: "app", target: path, action: v, direction: "out" })), msg, true);
  viewApp();
}

// ---------- devices on the local network ----------
// The scan runs in the desktop app with the user's rights (window.dockportLan*);
// a plain browser has no access to it.
const LAN = !!TOKEN && typeof window.dockportLanState === "function";
const DTYPE = { computer: "Bilgisayar", server: "Sunucu", phone: "Telefon / tablet", ios: "iPhone / iPad", apple: "Apple cihazı", router: "Modem / yönlendirici", network: "Ağ donanımı", printer: "Yazıcı",
  camera: "Kamera", nas: "Ağ diski (NAS)", tv: "TV / ekran", speaker: "Hoparlör", iot: "Akıllı ev", voip: "IP telefon", console: "Oyun konsolu" };
const DICON = {
  computer: "M3 5h18v11H3zM8 20h8M12 16v4", server: "M4 4h16v7H4zM4 13h16v7H4zM8 7.5h.01M8 16.5h.01", phone: "M7 2h10v20H7zM11 18h2", ios: "M7 2h10v20H7zM10.5 4.5h3M11 19h2", apple: "M7 2h10v20H7zM11 18h2",
  router: "M3 14h18v6H3zM7 17h.01M11 17h.01M12 14V9M8 7a6 6 0 0 1 8 0M6 4a9 9 0 0 1 12 0", network: "M3 9h18v7H3zM7 12.5h.01M11 12.5h.01M15 12.5h.01", printer: "M7 8V3h10v5M5 8h14v9h-2v4H7v-4H5zM8 16h8",
  camera: "M3 7h12v10H3zM15 11l6-3v8l-6-3", nas: "M4 3h16v18H4zM4 9h16M4 15h16M16 6h.01M16 12h.01M16 18h.01", tv: "M3 4h18v12H3zM8 20h8", speaker: "M6 2h12v20H6zM12 7h.01M12 18a3 3 0 1 0 0-6 3 3 0 0 0 0 6",
  iot: "M9 18h6M10 21h4M8 14a6 6 0 1 1 8 0l-1 2H9z", voip: "M5 3h4l2 5-3 2a11 11 0 0 0 6 6l2-3 5 2v4a2 2 0 0 1-2 2A16 16 0 0 1 3 5a2 2 0 0 1 2-2", console: "M6 7h12a4 4 0 0 1 4 5l-1 5a2 2 0 0 1-4 0l-2-2H9l-2 2a2 2 0 0 1-4 0l-1-5a4 4 0 0 1 4-5M7 11h3M8.5 9.5v3M16 11h.01",
  "": "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.7.3-1 .8-1 1.7M12 16.5h.01" };
const PORTNAME = { 21: "FTP", 22: "SSH", 23: "Telnet", 53: "DNS", 80: "HTTP", 135: "Windows RPC", 139: "NetBIOS", 443: "HTTPS", 445: "Dosya paylaşımı", 515: "Yazdırma", 554: "RTSP (video)", 631: "IPP (yazıcı)", 1883: "MQTT", 2049: "NFS",
  3306: "MySQL", 3389: "Uzak Masaüstü", 5000: "UPnP / web", 5432: "PostgreSQL", 5900: "VNC", 5985: "WinRM", 6379: "Redis", 8006: "Proxmox", 8080: "HTTP", 8443: "HTTPS", 9100: "Yazıcı", 32400: "Plex", 62078: "Apple eşleme" };
const dv = { st: null, byIp: new Map(), set: "all", open: new Set(), sig: "", apps: new Map(), nets: "" };
const devType = (d) => d.userType || d.type || "";
const devGiven = (d) => d.name || d.friendly || d.hostname || d.netbios || d.model || "";
const devName = (d) => devGiven(d) || (devType(d) ? DTYPE[devType(d)] : d.vendor || "Bilinmeyen cihaz");
const devTrusted = (d) => d.trusted || d.self || d.gateway;
const EVTXT = { new: "ilk kez görüldü", join: "bağlandı", leave: "ayrıldı" };
const devAt = (ip) => dv.byIp.get(ip);
// Dockport's own probing while it looks for devices
const isScanRow = (r) => /\\dockport(-ui)?\.exe$/i.test(r.path || "") && !/^(127\.|::1$)/.test(r.ip) && (isLan(r.ip) || /^(224|239)\./.test(r.ip));
async function lanRefresh() {
  if (!LAN) return null;
  const st = await window.dockportLanState(TOKEN);
  dv.st = st; dv.byIp = new Map();
  for (const d of (st.last && st.last.devices) || []) if (d.online) dv.byIp.set(d.ip, d);
  return st;
}
function devIcon(type) {
  const s = el("span", "avatar dvic"); s.setAttribute("aria-hidden", "true");
  const g = svgEl("svg", { viewBox: "0 0 24 24" }); g.append(svgEl("path", { d: DICON[type] || DICON[""] })); s.append(g);
  return s;
}
async function lanCall(fn, okMsg) {
  try { await fn(); if (okMsg) toast(okMsg); } catch (e) { toast("Hata: " + (e.message || e)); }
  dv.sig = ""; await viewDevices();
}
async function viewDevices() {
  $("#dv-none").hidden = LAN; $("#dv-app").hidden = !LAN;
  if (!LAN) return;
  const st = await lanRefresh();
  renderScanBox(st);
  const a = document.activeElement;
  if (a && a.closest && a.closest("#dv-list form")) return; // do not rebuild while the user edits
  const sig = JSON.stringify([st.last, st.partial, st.scanning, st.error]);
  if (sig !== dv.sig) { dv.sig = sig; renderDevices(); }
}
function renderScanBox(st) {
  const nets = (st.networks || []).map((n) => n.cidr + "|" + n.name).join(";"), sel = $("#dv-net");
  if (nets !== dv.nets) {
    dv.nets = nets; const cur = sel.value; sel.replaceChildren();
    for (const n of st.networks || []) { const o = el("option", null, n.name + " · " + n.cidr + (n.gateway ? "" : " · sanal ağ")); o.value = n.cidr; sel.append(o); }
    const c = el("option", null, "Başka aralık…"); c.value = "custom"; sel.append(c);
    if ([...sel.options].some((o) => o.value === cur) && cur !== "custom") sel.value = cur;
    $("#dv-cidr").hidden = sel.value !== "custom";
  }
  const b = $("#dv-scan"); b.textContent = st.scanning ? "Durdur" : "Ağı tara"; b.classList.toggle("ghost", st.scanning);
  sel.disabled = $("#dv-cidr").disabled = $("#dv-ports").disabled = st.scanning;
  $("#dv-prog").hidden = !st.scanning; $("#dv-bar").style.width = st.percent + "%"; $("#dv-prog").setAttribute("aria-valuenow", st.percent);
  const l = st.last;
  $("#dv-stat").textContent = st.scanning ? st.phase + " · %" + st.percent : st.error ? st.error
    : l ? "Son tarama " + relTime(l.lastScan) + " · " + l.cidr + " · " + l.seconds + " sn" + (l.ports ? "" : " · portlar taranmadı") : "Bu ağ henüz taranmadı.";
  $("#dv-stat").classList.toggle("bad", !st.scanning && !!st.error);
  $("#dv-forget").hidden = !l || st.scanning;
  $("#dv-watch").setAttribute("aria-checked", String(st.watch));
  const chk = st.lastCheck && !st.lastCheck.startsWith("0001") ? st.lastCheck : "", late = chk && Date.now() - new Date(chk) > 10 * 60e3;
  $("#dv-watch-s").textContent = !st.watch ? "Kapalı. Açınca Dockport 2 dakikada bir yalnızca kimlerin bağlı olduğuna bakar; port taramaz."
    : !l ? "Açık, ama önce bu ağı bir kez taraman gerekiyor. Yalnızca taradığın ağlar izlenir."
      : !chk ? "Açık · ilk yoklama birazdan" : late ? "Açık, ama son yoklama " + relTime(chk) + ". Bilgisayar yeni uyandıysa bekle; sürerse Dockport'u kapatıp aç."
        : "Açık · 2 dakikada bir · son yoklama " + relTime(chk);
  const mu = $("#dv-muted"); mu.hidden = !(st.watch && st.muted);
}
function renderDevices() {
  const st = dv.st, scanning = st.scanning && st.partial;
  const all = scanning ? st.partial.map((d) => { const k = ((st.last && st.last.devices) || []).find((x) => (d.mac ? x.mac === d.mac : x.ip === d.ip)); return { ...d, key: d.mac || "ip:" + d.ip, online: true, busy: true, name: k && k.name, userType: k && k.userType, trusted: k && k.trusted }; }) : (st.last && st.last.devices) || [];
  const sets = { all, online: all.filter((d) => d.online), new: all.filter((d) => d.new), unk: all.filter((d) => !devTrusted(d)) };
  dv.anyTrusted = all.some((d) => d.trusted);
  const ta = $("#dv-trustall"); const on = sets.unk.filter((d) => d.online).length;
  ta.hidden = st.scanning || on < 2; ta.textContent = "Çevrimiçi olanları tanıyorum (" + on + ")";
  renderEvents(st.last);
  for (const k in sets) $("#dv-n-" + k).textContent = sets[k].length;
  document.querySelectorAll("#dv-seg button").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.s === dv.set)));
  const ts = $("#dv-type"), cur = ts.value, have = new Map();
  for (const d of all) have.set(devType(d), (have.get(devType(d)) || 0) + 1);
  ts.replaceChildren(); const any = el("option", null, "Tüm türler"); any.value = "*"; ts.append(any);
  for (const [t, n] of [...have].sort((a, b) => b[1] - a[1])) { const o = el("option", null, (DTYPE[t] || "Bilinmiyor") + " (" + n + ")"); o.value = t; ts.append(o); }
  ts.value = have.has(cur) ? cur : "*";
  const q = $("#dv-q").value.trim().toLowerCase();
  const rows = sets[dv.set].filter((d) => (ts.value === "*" || devType(d) === ts.value) &&
    (!q || [devName(d), d.ip, d.mac, d.vendor, d.hostname, d.model, DTYPE[devType(d)], (d.ports || []).join(" ")].join(" ").toLowerCase().includes(q)));
  $("#dv-sub").textContent = all.length ? sets.online.length + " çevrimiçi" + (all.length > sets.online.length ? " · " + (all.length - sets.online.length) + " çevrimdışı" : "") : "";
  const list = $("#dv-list"); list.replaceChildren();
  for (const d of rows) list.append(deviceRow(d));
  if (!rows.length) list.append(el("div", "empty", all.length ? "Süzgeçle eşleşen cihaz yok" : st.scanning ? "Cihazlar aranıyor…" : "Ağdaki cihazları görmek için “Ağı tara”ya basın"));
}
function evRow(e, who) {
  const li = el("li"); li.append(el("span", "sdot" + (e.kind === "leave" ? " off" : e.kind === "new" ? " new" : "")));
  if (who) li.append(el("strong", null, who));
  li.append(el("span", null, EVTXT[e.kind] || e.kind), el("span", "muted mono", e.ip), el("span", "muted t", fmtDateTime(e.at)));
  return li;
}
function renderEvents(last) {
  const evs = ((last && last.events) || []).slice(-30).reverse(), by = new Map(((last && last.devices) || []).map((d) => [d.key, d])), ul = $("#dv-ev");
  $("#dv-ev-n").textContent = evs.length ? "· en yeni " + evs.length : ""; ul.replaceChildren();
  for (const e of evs) ul.append(evRow(e, by.has(e.key) ? devName(by.get(e.key)) : e.ip));
  if (!evs.length) ul.append(el("li", "muted", "Henüz hareket yok. Bağlanan ve ayrılan cihazlar, haber verme açıkken veya ağı her taradığında burada görünür."));
}
function deviceRow(d) {
  const open = dv.open.has(d.key), type = devType(d);
  const unk = dv.anyTrusted && !devTrusted(d);
  const w = el("div", "na-row dvrow" + (open ? " open" : "") + (d.online ? "" : " off") + (unk ? " unk" : "")); w.setAttribute("role", "listitem");
  const t = el("button", "na-main"); t.type = "button"; t.setAttribute("aria-expanded", String(open));
  const nm = el("span", "dvnm"); nm.append(el("strong", null, devName(d)), el("small", "mono", d.ip));
  const ports = d.self ? "–" : (d.ports || []).length ? d.ports.slice(0, 5).join(", ") + (d.ports.length > 5 ? " +" + (d.ports.length - 5) : "") : "–";
  t.append(el("span", "chev", "›"), devIcon(type), nm, el("span", "na-gs", DTYPE[type] || "Bilinmiyor"),
    el("span", "na-gs", d.vendor || (d.randomMac ? "Gizli (rastgele MAC)" : "–")), el("span", "na-gs mono", d.mac || "–"), el("span", "na-gs mono", ports),
    el("span", "chip" + (d.new || (unk && d.online) ? " new" : ""), d.self ? "Bu bilgisayar" : d.busy ? "İnceleniyor" : d.new ? "Yeni" : unk && d.online ? "Tanınmıyor" : d.online ? "Çevrimiçi" : "Çevrimdışı"));
  t.addEventListener("click", () => { open ? dv.open.delete(d.key) : dv.open.add(d.key); renderDevices(); });
  w.append(t);
  if (open) w.append(deviceDetail(d));
  return w;
}
function deviceDetail(d) {
  const box = el("div", "dvdet"), dl = el("dl", "kv"), side = el("div", "dvside");
  const add = (k, v) => { if (v) dl.append(el("dt", null, k), el("dd", null, String(v))); };
  add("IP adresi", d.ip); add("MAC adresi", d.mac ? d.mac + (d.randomMac ? " · rastgele (cihaz gerçek adresini gizliyor)" : "") : ""); add("Üretici", d.vendor);
  add("Tür", (DTYPE[devType(d)] || "Bilinmiyor") + (d.userType ? " · sen seçtin" : d.type ? " · tahmin" : ""));
  add("Ağdaki adı", d.hostname); add("Tanıttığı ad", d.friendly); add("Model", [d.manufacturer, d.model].filter(Boolean).join(" ")); add("NetBIOS", d.netbios !== d.hostname ? d.netbios : "");
  if (!d.busy) add("Açık portlar", d.self ? "bu bilgisayar kendini taramaz" : (d.ports || []).map((p) => p + (PORTNAME[p] ? " " + PORTNAME[p] : "")).join(", ") || (dv.st.last.ports ? "denenen portlarda yok" : "taranmadı"));
  add("Web sayfası", d.httpTitle); add("Web sunucusu", d.httpServer); add("Sertifika", d.tlsName); add("SSH", d.ssh); add("SNMP", d.snmp);
  add("Duyurduğu servisler", (d.services || []).join(", "));
  if (d.firstSeen) { add("İlk görülme", fmtDateTime(d.firstSeen)); add("Son görülme", fmtDateTime(d.lastSeen)); }
  if (!d.busy) {
    const f = el("form", "dvedit"), n = el("input"), s = el("select"), ok = el("button", "ghost small", "Kaydet");
    n.type = "text"; n.maxLength = 60; n.value = d.name || ""; n.placeholder = devName(d); n.setAttribute("aria-label", "Cihaza verdiğin ad");
    s.setAttribute("aria-label", "Cihaz türü");
    const auto = el("option", null, "Tür: otomatik" + (d.type ? " (" + DTYPE[d.type] + ")" : "")); auto.value = ""; s.append(auto);
    for (const k in DTYPE) { const o = el("option", null, DTYPE[k]); o.value = k; s.append(o); }
    s.value = d.userType || ""; ok.type = "submit"; f.append(n, s, ok);
    f.addEventListener("submit", (e) => { e.preventDefault(); ok.focus(); ok.blur(); lanCall(() => window.dockportLanEdit(TOKEN, d.key, n.value.trim(), s.value), "Kaydedildi"); });
    side.append(el("h3", null, "Ad ve tür"), f);
    if (!d.self && !d.gateway) {
      const tb = el("button", d.trusted ? "ghost small" : "small", d.trusted ? "✓ Tanıdığım cihaz · geri al" : "Tanıyorum"); tb.type = "button";
      tb.addEventListener("click", () => lanCall(() => window.dockportLanTrust(TOKEN, [d.key], !d.trusted), d.trusted ? "Onay geri alındı" : devName(d) + " tanıdıklara eklendi"));
      const p = el("div", "dvacts"); p.append(tb); side.append(p);
    }
    const acts = el("div", "dvacts");
    const b = (label, fn) => { const x = el("button", "ghost small", label); x.type = "button"; x.addEventListener("click", fn); acts.append(x); };
    const has = (p) => d.online && !d.self && (d.ports || []).includes(p), go = (k) => () => lanCall(() => window.dockportLanOpen(TOKEN, d.ip, k));
    if (has(80)) b("Web sayfasını aç", go("http")); else if (has(443)) b("Web sayfasını aç (HTTPS)", go("https"));
    if (has(3389)) b("Uzak Masaüstü", go("rdp"));
    b("IP kopyala", () => navigator.clipboard.writeText(d.ip).then(() => toast("Kopyalandı")));
    b("Ağ etkinliğinde göster", () => { $("#cn-q").value = d.ip; cn.scope = "24h"; cn.page = 0; cn.fetched = 0; cn.data = []; location.hash = "#/connections"; });
    side.append(acts);
    if (!d.self) { const h = el("h3", null, "Bu bilgisayardan bağlanan uygulamalar"); h.append(el("span", "muted", " · 24 sa")); const ul = el("ul", "dvapps"); side.append(h, ul); fillDeviceApps(d.ip, ul); }
  }
  const evs = ((dv.st.last && dv.st.last.events) || []).filter((e) => e.key === d.key).slice(-8).reverse();
  if (evs.length) { const ul = el("ul", "dvev"); for (const e of evs) ul.append(evRow(e)); side.append(el("h3", "dvevh", "Bağlanma geçmişi"), ul); }
  box.append(dl, side);
  return box;
}
async function fillDeviceApps(ip, ul) {
  let c = dv.apps.get(ip);
  if (!c || Date.now() - c.at > 15000) {
    ul.replaceChildren(el("li", "muted", "Yükleniyor…"));
    try {
      const h = await api("/api/v1/history/connections?limit=10000&since=24h&q=" + encodeURIComponent(ip)), m = new Map();
      for (const f of h) {
        const r = rowFromFlow(f); if (r.ip !== ip || isScanRow(r)) continue;
        const k = appKey(r.path, r.app, r.svc), x = m.get(k) || { name: r.app, path: r.path, svc: r.svc, n: 0, b: 0 }; x.n++; x.b += r.sent + r.recv; m.set(k, x);
      }
      c = { at: Date.now(), rows: [...m.values()].sort((a, b) => b.n - a.n).slice(0, 8) }; dv.apps.set(ip, c);
    } catch (e) { ul.replaceChildren(el("li", "muted", "Geçmiş okunamadı: " + e.message)); return; }
  }
  ul.replaceChildren();
  for (const x of c.rows) { const li = el("li"), a = el("a", "applink", friendly(x.name, x.path, x.svc)); a.href = appHref(x.path, x.name, x.svc); li.append(a, el("span", "muted", x.n + " bağlantı · " + fmtBytes(x.b))); ul.append(li); }
  if (!c.rows.length) ul.append(el("li", "muted", "Son 24 saatte bağlantı yok"));
}

// ---------- dns ----------
let dnsData = [];
function renderDNS() {
  const q = $("#dn-q").value.trim().toLowerCase(), okOnly = $("#dn-ok").checked;
  const rows = dnsData.filter((d) => (!okOnly || d.ips.length || (d.cnames && d.cnames.length)) &&
    (!q || (d.domain + " " + d.process.name + " " + d.ips.join(" ")).toLowerCase().includes(q)));
  $("#dn-count").textContent = rows.length + " / " + dnsData.length;
  fillTable($("#dn-table tbody"), rows, dnsLiveCols, "Sorgu yok");
}
const dnsCols = [
  { render: (d) => fmtDateTime(d.time) },
  { render: (d) => domainCell(d.domain, d.lists), title: (d) => (d.cnames || []).join(" → ") },
  { render: (d) => QTYPE[d.qtype] || d.qtype },
  { render: (d) => d.ips.length ? d.ips.join(", ") : (d.status ? "hata " + d.status : "–"), cls: "mono", title: (d) => d.ips.join("\n") },
  { render: (d) => appCell(d.process), title: (d) => d.process.path || "" },
];
const dnsLiveCols = [...dnsCols, { render: (d) => blockedDomain(d.domain) ? el("span", "tag blocked", "Engelli") : blockButton("Engelle", () => { if (confirm(d.domain + " ve alt domainleri engellensin mi?")) act(() => send("POST", "/api/v1/firewall/rules", { kind: "domain", target: d.domain, direction: "out" }), d.domain + " engellendi", true).then(viewDNS); }) }];
async function viewDNS() { const [d] = await Promise.all([api("/api/v1/dns?limit=2000"), loadFwRules()]); dnsData = d; renderDNS(); }

// ---------- history ----------
function historyParams() {
  const p = new URLSearchParams({ since: $("#hs-since").value, limit: "1000" });
  const q = $("#hs-q").value.trim(); if (q) p.set("q", q);
  if ($("#hs-kind").value === "connections") {
    if ($("#hs-proto").value) p.set("proto", $("#hs-proto").value);
    if ($("#hs-dir").value) p.set("dir", $("#hs-dir").value);
  }
  return p;
}
function updateExportLinks() {
  const kind = $("#hs-kind").value, p = historyParams(); p.set("limit", "10000");
  p.set("format", "csv"); $("#hs-csv").href = "/api/v1/export/" + kind + "?" + p;
  p.set("format", "json"); $("#hs-json").href = "/api/v1/export/" + kind + "?" + p;
  document.querySelectorAll(".conn-only").forEach((e) => { e.hidden = kind !== "connections"; });
}
async function viewHistory() {
  updateExportLinks();
  const kind = $("#hs-kind").value, p = historyParams();
  const rows = await api("/api/v1/history/" + kind + "?" + p);
  const head = $("#hs-table thead");
  if (kind === "dns") {
    head.replaceChildren(headRow(["Zaman", "Domain", "Tür", "Yanıt", "Uygulama"]));
    fillTable($("#hs-table tbody"), rows, dnsCols, "Eşleşen kayıt yok");
  } else {
    head.replaceChildren(headRow(["Başlangıç", "Süre", "Uygulama", "Yön", "Proto", "Uzak uç", "Konum / ağ", "Domain", "Gönd.", "Alın."]));
    fillTable($("#hs-table tbody"), rows, [
      { render: (f) => fmtDateTime(f.started) },
      { render: (f) => f.ended ? dur(new Date(f.ended) - new Date(f.started)) : "açık" },
      { render: (f) => appCell(f.process), title: (f) => f.process.path || "" },
      { render: (f) => dirTag(f.direction) }, { render: (f) => f.protocol.toUpperCase() },
      { render: (f) => f.remote, cls: "mono" }, { render: geoCell, title: geoTitle }, { render: (f) => domainCell(f.domain, f.lists) },
      { render: (f) => fmtBytes(f.bytesSent), cls: "num" }, { render: (f) => fmtBytes(f.bytesRecv), cls: "num" },
    ], "Eşleşen kayıt yok");
  }
  $("#hs-count").textContent = rows.length + " kayıt" + (rows.length >= 1000 ? " (ilk 1000)" : "");
}
const headRow = (names) => { const tr = el("tr"); names.forEach((n) => tr.append(el("th", null, n))); return tr; };
const dur = (ms) => ms < 1000 ? ms + " ms" : ms < 60000 ? (ms / 1000).toFixed(1) + " sn" : ms < 3600000 ? Math.round(ms / 60000) + " dk" : (ms / 3600000).toFixed(1) + " sa";

// ---------- firewall ----------
const KIND = { app: "Uygulama", ip: "IP", domain: "Domain" };
const DIR = { out: "Giden", in: "Gelen", both: "Her iki yön" };
const HINT = {
  app: "Uygulamanın .exe dosyasının tam yolu. Yerel döngü (127.0.0.1) her zaman açık kalır. Uygulamalar sayfasından tek tıkla da engelleyebilirsiniz.",
  domain: "Domain ve tüm alt domainleri. DNS ile öğrenilen IP adresleri engellenir; aynı IP'yi paylaşan başka siteler de etkilenebilir. Tarayıcının kendi DNS-over-HTTPS özelliği açıksa bu kural tam etkili olmaz.",
  ip: "Tek adres (203.0.113.7) veya ağ (203.0.113.0/24). Yerel döngü engellenemez.",
};
function updateFwForm() {
  const k = $("#fw-kind").value;
  $("#fw-target").placeholder = { app: "C:\\Program Files\\…\\uygulama.exe", domain: "ornek.com", ip: "203.0.113.7 veya 203.0.113.0/24" }[k];
  $("#fw-action").hidden = k !== "app"; if (k !== "app") $("#fw-action").value = "block";
  $("#fw-hint").textContent = HINT[k];
}
async function viewFirewall() {
  const [s, log] = await Promise.all([api("/api/v1/firewall"), api("/api/v1/firewall/changes?limit=50")]);
  lastFw = s;
  fwRules = s.rules || [];
  $("#fw-ro").hidden = !!TOKEN;
  document.querySelectorAll(".needs-token").forEach((e) => { e.disabled = !TOKEN; e.classList.toggle("disabled", !TOKEN); });
  $("#fw-state").classList.toggle("off", !s.enabled);
  $("#fw-state-t").textContent = s.enabled ? (s.engineOpen ? "Güvenlik duvarı açık" : "Güvenlik duvarı başlatılamadı") : "Güvenlik duvarı kapalı";
  $("#fw-state-s").textContent = s.engineError ? s.engineError : s.enabled
    ? fwRules.filter((r) => r.enabled).length + " etkin kural · Windows'ta doğrulanmış " + s.filters + " WFP filtresi"
    : "Kurallar saklanıyor ama uygulanmıyor; WFP filtresi yok.";
  $("#fw-toggle").textContent = s.enabled ? "Kapat" : "Aç";
  $("#fw-toggle").className = (s.enabled ? "ghost" : "") + " needs-token";
  $("#fw-toggle").disabled = !TOKEN;
  fillTable($("#fw-table tbody"), fwRules, [
    { render: (r) => {
      const c = el("label", "switch"); const i = el("input"); i.type = "checkbox"; i.checked = r.enabled; i.disabled = !TOKEN;
      i.title = r.enabled ? "Devre dışı bırak" : "Etkinleştir";
      i.addEventListener("change", () => act(() => send("PATCH", "/api/v1/firewall/rules/" + r.id, { enabled: i.checked }), i.checked ? "Kural etkin" : "Kural devre dışı", true));
      c.append(i, el("span", r.error ? "st err" : r.enabled ? "st" : "st off", r.error ? "Hata" : r.enabled ? "Etkin" : "Kapalı")); return c;
    }, title: (r) => r.error || "" },
    { render: (r) => KIND[r.kind] || r.kind },
    { render: (r) => { const d = el("div", "app"); d.append(el("span", "mono", r.target)); if (r.resolvedIps && r.resolvedIps.length) d.append(el("small", null, r.resolvedIps.length + " IP: " + r.resolvedIps.slice(0, 4).join(", ") + (r.resolvedIps.length > 4 ? " …" : ""))); return d; },
      title: (r) => r.target + (r.resolvedIps ? "\n" + r.resolvedIps.join("\n") : "") },
    { render: (r) => ({ "lan-only": "Yalnızca yerel ağ", allow: "İzin ver" })[r.action] || "Engelle" },
    { render: (r) => DIR[r.direction] || r.direction },
    { render: (r) => r.filters, cls: "num", title: () => "Windows Filtreleme Platformu'nda şu anda kurulu olduğu doğrulanan filtre sayısı" },
    { render: (r) => fmtDateTime(r.created) },
    { render: (r) => blockButton("Sil", () => act(() => send("DELETE", "/api/v1/firewall/rules/" + r.id), "Kural silindi", true)) },
  ], "Henüz kural yok. Aşağıdaki formdan veya Uygulamalar / DNS sayfalarından ekleyebilirsiniz.");
  const ul = $("#fw-log"); ul.replaceChildren();
  if (!log.length) ul.append(el("li", "muted", "Değişiklik yok"));
  for (const c of log) {
    const li = el("li"); li.append(el("span", "t", fmtDateTime(c.time)), el("span", "d" + (c.undone ? " undone" : ""), c.summary));
    if (c.undone) li.append(el("span", "a", "geri alındı"));
    ul.append(li);
  }
  await renderAsk();
  await renderBlocked(s.enabled);
}

// ---------- ask mode ----------
async function renderAsk() {
  const a = await api("/api/v1/firewall/ask");
  const fw = lastFw;
  $("#ask-card").classList.toggle("off", !a.enabled);
  $("#ask-t").textContent = a.enabled ? (a.active ? "Sor modu açık" : "Sor modu açık, ama etkin değil") : "Sor modu kapalı";
  $("#ask-toggle").textContent = a.enabled ? "Kapat" : "Aç";
  $("#ask-toggle").className = (a.enabled ? "ghost" : "") + " needs-token";
  $("#ask-toggle").disabled = !TOKEN;
  $("#ask-auto").checked = a.autoWindows; $("#ask-auto").disabled = !TOKEN;
  const notes = [];
  if (a.error) notes.push("Hata: " + a.error);
  if (a.enabled && fw && !fw.enabled) notes.push("Güvenlik duvarı kapalı olduğu için sor modu uygulanmıyor.");
  if (a.enabled && !a.collecting) notes.push("Windows engellenen bağlantı olaylarını kaydetmiyor; istekler görünmeyebilir.");
  if (a.kernelDrops) notes.push(a.kernelDrops + " çekirdek (uygulamasız) bağlantı denemesi durduruldu.");
  if (a.enabled) notes.push("Bir uygulamanın ilk bağlantı denemesi düşer; izin verdikten sonra uygulama yeniden denediğinde bağlanır.");
  $("#ask-note").textContent = notes.join(" ");
  const ps = a.prompts || [];
  $("#ask-prompts-w").hidden = !a.enabled && !ps.length;
  $("#ask-count").textContent = ps.length || "";
  fillTable($("#ask-table tbody"), ps, [
    { render: (p) => { const d = el("div", "app"); d.append(el("span", null, p.name)); d.append(el("small", null, p.path)); return d; }, title: (p) => p.path },
    { render: (p) => (p.remote || "–") + (p.protocol ? " · " + p.protocol.toUpperCase() : ""), cls: "mono" },
    { render: (p) => p.count, cls: "num" },
    { render: (p) => fmtDateTime(p.last) },
    { render: (p) => {
      const w = el("div", "btns");
      const ok = blockButton("İzin ver", () => act(() => send("POST", "/api/v1/firewall/rules", { kind: "app", target: p.path, action: "allow", direction: "out" }), p.name + " için izin verildi", true));
      ok.classList.remove("ghost");
      w.append(ok, blockButton("Engelle", () => act(() => send("POST", "/api/v1/firewall/rules", { kind: "app", target: p.path, action: "block", direction: "out" }), p.name + " engellendi", true)),
        blockButton("Yoksay", () => act(() => send("POST", "/api/v1/firewall/ask/dismiss", { path: p.path }), "İstek kaldırıldı (uygulama engelli kalır)")));
      return w;
    } },
  ], "İzin bekleyen uygulama yok.");
}

// ---------- about ----------
async function viewAbout() {
  const s = await refreshStatus();
  $("#ab-version").textContent = s.version;
  const dl = $("#ab-status"); dl.replaceChildren();
  const add = (k, v) => dl.append(el("dt", null, k), el("dd", null, String(v)));
  add("Sürüm", s.version); add("Başlangıç", fmtDateTime(s.started)); add("ETW oturumu", s.etwSession);
  add("Canlı akış", s.liveFlows); add("Ağ olayı", s.netEvents.toLocaleString("tr-TR"));
  add("DNS olayı", s.dnsEvents.toLocaleString("tr-TR")); add("Ayrıştırma hatası", s.parseErrors);
}

// ---------- router ----------
 const views = { overview: [viewOverview, 5000], connections: [viewConnections, 2000], apps: [viewApps, 5000], app: [viewApp, 4000], devices: [viewDevices, 1000], dns: [viewDNS, 3000], history: [viewHistory, 0], firewall: [viewFirewall, 4000], lists: [viewLists, 5000], about: [viewAbout, 5000] };
let timer = null, current = null;
function route() {
  const raw = location.hash.replace(/^#\/?/, "") || "overview", slash = raw.indexOf("/");
  const name = slash < 0 ? raw : raw.slice(0, slash);
  if (name === "app") { const k = decodeURIComponent(raw.slice(slash + 1)); if (k !== ad.key) { ad.key = k; ad.open.clear(); ad.fetched = 0; ad.day = null; ad.hist = null; ad.scope = "live"; } }
  current = views[name] ? name : "overview";
  document.querySelectorAll(".view").forEach((v) => { v.hidden = v.id !== "view-" + current; });
  document.querySelectorAll("nav a").forEach((a) => a.classList.toggle("active", a.dataset.route === (current === "app" ? "apps" : current)));
  clearInterval(timer);
  const [fn, every] = views[current];
  const run = () => fn().catch((e) => console.warn(current, e.message));
  run();
  if (every && !globalState.paused) timer = setInterval(run, every);
}

$("#cn-pause").addEventListener("click", (e) => { cn.paused = !cn.paused; e.target.textContent = cn.paused ? "Devam et" : "Duraklat"; if (!cn.paused) { cn.fetched = 0; viewConnections(); } else renderConnections(); });
let cnT = 0;
$("#cn-q").addEventListener("input", () => { clearTimeout(cnT); cnT = setTimeout(() => { cn.page = 0; renderConnections(); }, 150); });
$("#na-form").addEventListener("submit", (e) => e.preventDefault());
$("#cn-loop").addEventListener("change", () => { cn.page = 0; renderConnections(); });
document.querySelectorAll(".na-filters input[data-f]").forEach((c) => c.addEventListener("change", () => { c.checked ? cn.f[c.dataset.f].add(c.value) : cn.f[c.dataset.f].delete(c.value); cn.page = 0; renderConnections(); }));
document.querySelectorAll(".na-filters .dd").forEach((d) => d.addEventListener("toggle", () => {
  if (d.open) { document.querySelectorAll(".na-filters .dd[open]").forEach((o) => { if (o !== d) o.open = false; }); renderFacetMenus(); }
}));
document.addEventListener("click", (e) => { document.querySelectorAll(".dd[open], .na-act[open]").forEach((d) => { if (!d.contains(e.target)) d.open = false; }); });
document.addEventListener("keydown", (e) => { if (e.key === "Escape") document.querySelectorAll(".dd[open], .na-act[open]").forEach((d) => { d.open = false; d.querySelector("summary").focus(); }); });
$("#na-group").addEventListener("change", (e) => { cn.group = e.target.value; cn.page = 0; renderConnections(); });
$("#na-sort").addEventListener("change", (e) => { cn.sort = e.target.value; cn.page = 0; renderConnections(); });
document.querySelectorAll("#na-scope button").forEach((b) => b.addEventListener("click", () => { cn.scope = b.dataset.s; cn.page = 0; cn.fetched = 0; cn.open.clear(); viewConnections(); }));
$("#cn-scan").addEventListener("change", () => { cn.page = 0; renderConnections(); });
$("#dv-form").addEventListener("submit", (e) => {
  e.preventDefault();
  if (dv.st && dv.st.scanning) { lanCall(() => window.dockportLanCancel(TOKEN)); return; }
  const n = $("#dv-net").value;
  dv.open.clear(); lanCall(() => window.dockportLanStart(TOKEN, n === "custom" ? $("#dv-cidr").value.trim() : n, $("#dv-ports").checked));
});
$("#dv-net").addEventListener("change", (e) => { $("#dv-cidr").hidden = e.target.value !== "custom"; if (e.target.value === "custom") $("#dv-cidr").focus(); });
$("#dv-forget").addEventListener("click", () => { if (confirm("Hatırlanan tüm cihazlar, verdiğin adlar ve türler silinsin mi?\n\nBu geri alınamaz.")) lanCall(() => window.dockportLanForget(TOKEN), "Cihaz listesi silindi"); });
$("#dv-watch").addEventListener("click", () => { const on = !(dv.st && dv.st.watch); lanCall(() => window.dockportLanWatch(TOKEN, on), on ? "Yeni cihaz bildirimi açık" : "Yeni cihaz bildirimi kapalı"); });
$("#dv-trustall").addEventListener("click", () => {
  const ds = dv.st.last.devices.filter((d) => d.online && !devTrusted(d)); // absent devices are approved one by one
  if (confirm("Şu cihazların hepsini tanıyor musun?\n\n" + ds.map((d) => "• " + devName(d) + " · " + d.ip).join("\n"))) lanCall(() => window.dockportLanTrust(TOKEN, ds.map((d) => d.key), true), ds.length + " cihaz tanıdıklara eklendi");
});
$("#dv-q").addEventListener("input", () => { if (dv.st) renderDevices(); });
$("#dv-type").addEventListener("change", () => { if (dv.st) renderDevices(); });
document.querySelectorAll("#dv-seg button").forEach((b) => b.addEventListener("click", () => { dv.set = b.dataset.s; if (dv.st) renderDevices(); }));
$("#ap-q").addEventListener("input", () => viewApps());
$("#ap-form").addEventListener("submit", (e) => e.preventDefault());
document.querySelectorAll("#ap-seg button").forEach((b) => b.addEventListener("click", () => { ap.set = b.dataset.s; viewApps(); }));
document.querySelectorAll("#ad-scope button").forEach((b) => b.addEventListener("click", () => { ad.scope = b.dataset.s; ad.open.clear(); viewApp(); }));
$("#ad-group").addEventListener("change", (e) => { ad.group = e.target.value; renderAppList(); });
document.querySelectorAll("#ad-access input").forEach((i) => i.addEventListener("change", () => setAccess(i.value)));
["#dn-q", "#dn-ok"].forEach((s) => $(s).addEventListener("input", renderDNS));
$("#hs-form").addEventListener("submit", (e) => { e.preventDefault(); viewHistory(); });
["#hs-kind", "#hs-since", "#hs-proto", "#hs-dir", "#hs-q"].forEach((s) => $(s).addEventListener("change", updateExportLinks));
$("#hs-q").addEventListener("input", updateExportLinks);

$("#fw-kind").addEventListener("change", updateFwForm); updateFwForm();
$("#fw-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const body = { kind: $("#fw-kind").value, target: $("#fw-target").value.trim(), direction: $("#fw-dir").value, action: $("#fw-action").value };
  act(() => send("POST", "/api/v1/firewall/rules", body).then(() => { $("#fw-target").value = ""; }), "Kural eklendi", true);
});
$("#fw-toggle").addEventListener("click", () => setFirewall($("#fw-toggle").textContent === "Aç"));
const undo = () => act(() => send("POST", "/api/v1/firewall/undo").then((r) => { $("#toast").hidden = true; return r; }), "Geri alındı");
$("#fw-undo").addEventListener("click", undo);
$("#toast-undo").addEventListener("click", () => { undo().then(() => { if (current !== "firewall") route(); }); });
$("#fw-import").addEventListener("change", async (e) => {
  const f = e.target.files[0]; e.target.value = ""; if (!f) return;
  let data; try { data = JSON.parse(await f.text()); } catch (_) { toast("Hata: dosya geçerli JSON değil"); return; }
  const n = (data.rules || []).length;
  const replace = confirm(n + " kural bulundu.\n\nTamam: mevcut kuralların YERİNE koy\nİptal: mevcut kurallara EKLE");
  act(() => send("POST", "/api/v1/firewall/import?mode=" + (replace ? "replace" : "merge"), data), "Yedek yüklendi", true);
});

$("#ls-update").addEventListener("click", () => {
  $("#ls-update").disabled = true; $("#ls-update").textContent = "Güncelleniyor…";
  act(() => send("POST", "/api/v1/intel/update").then((r) => { toast("Listeler: " + r.result); }), "Güncelleme bitti").then(() => viewLists().catch(() => {}));
});
$("#ls-auto").addEventListener("change", (e) => act(() => send("POST", "/api/v1/intel/settings", { autoUpdate: e.target.checked }), e.target.checked ? "Haftalık otomatik güncelleme açık" : "Otomatik güncelleme kapalı").then(() => viewLists().catch(() => {})));
["#ls-since", "#ls-cat"].forEach((s) => $(s).addEventListener("change", () => viewLists().catch(() => {})));

window.addEventListener("hashchange", route);
setInterval(() => refreshStatus().catch(() => {}), 5000);
refreshGlobal().catch(() => {}); setInterval(() => refreshGlobal().catch(() => {}), 5000);
$("#pl-fw").addEventListener("click", () => setFirewall(!(globalState.fw && globalState.fw.enabled)));
$("#pl-ask").addEventListener("click", () => setAsk(!(globalState.ask && globalState.ask.enabled)));
$("#ov-sw-fw").addEventListener("click", () => setFirewall(!(globalState.fw && globalState.fw.enabled)));
$("#ov-sw-ask").addEventListener("click", () => setAsk(!(globalState.ask && globalState.ask.enabled)));
$("#pl-pause").addEventListener("click", (e) => {
  globalState.paused = !globalState.paused;
  const b = e.currentTarget; b.setAttribute("aria-pressed", String(globalState.paused));
  b.title = globalState.paused ? "Canlı yenilemeyi sürdür" : "Canlı yenilemeyi duraklat";
  toast(globalState.paused ? "Canlı yenileme duraklatıldı" : "Canlı yenileme sürüyor");
  route();
});
$("#g-form").addEventListener("submit", (e) => {
  e.preventDefault();
  $("#cn-q").value = $("#g-q").value.trim();
  if (current === "connections") renderConnections(); else location.hash = "#/connections";
});
$("#ask-toggle").addEventListener("click", () => setAsk($("#ask-toggle").textContent === "Aç"));
$("#ask-auto").addEventListener("change", (e) => act(() => send("POST", "/api/v1/firewall/ask/auto", { enabled: e.target.checked }), e.target.checked ? "Windows bileşenlerine otomatik izin açık" : "Windows bileşenlerine otomatik izin kapalı", true));
refreshStatus().catch(() => {});
lanRefresh().catch(() => {}); setInterval(() => { if (current !== "devices") lanRefresh().catch(() => {}); }, 15000);
route();
