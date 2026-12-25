"use strict";
const $ = id => document.getElementById(id);
const live = BOOT.mode === "live";
const offline = BOOT.mode === "offline";
const groups = {
  ssh: ["SSH", "#55dfc2"], other: ["Other", "#6ba9ff"],
  invalid: ["Malformed", "#b197ff"], quiet: ["No data", "#59708b"]
};
const stages = {
  banner: ["ssh", "SSH greeting", "The client sent an SSH identification line. No complete proposal was observed."],
  offer: ["ssh", "SSH proposal", "The client sent a greeting and a structurally valid initial key-exchange proposal. Perch stopped before negotiation."],
  http: ["other", "HTTP prefix", "The opening bytes resembled an HTTP request. No request text was saved."],
  tls: ["other", "TLS prefix", "The opening bytes resembled a TLS handshake."],
  other: ["other", "Other traffic", "The first bytes did not match a recognized protocol."],
  bad_id: ["invalid", "Invalid greeting", "The first line was too long or had an unsupported SSH identification format."],
  bad_packet: ["invalid", "Invalid packet", "The first packet after an SSH greeting did not fit the expected proposal format."],
  idle: ["quiet", "Timed out", "The client sent no data before the timeout."],
  closed: ["quiet", "Closed early", "The connection closed before a usable greeting was read."]
};
const info = r => Object.hasOwn(stages, r.stage) ? stages[r.stage] : stages.other;
const group = r => info(r)[0];
const greeting = r => group(r) === "ssh" || r.stage === "bad_packet";
const clock = ts => new Date(ts).toISOString().slice(11, 19);
const stamp = ts => new Date(ts).toISOString().slice(0, 19).replace("T", " ") + " UTC";
const fmt = n => n.toLocaleString("en-US");
const icon = id => '<svg class="ic" aria-hidden="true"><use href="#i-' + id + '"/></svg>';
let now = BOOT.now || Date.now(), rows = BOOT.rows || [], visible = [], filtered = [];
let page = 0, alertsOnly = false, last = -1, loading = false, running = false;
let toastTimer, points, online = false;
const perPage = 8;

function toast(text) {
  clearTimeout(toastTimer);
  $("toast").textContent = text;
  $("toast").hidden = false;
  toastTimer = setTimeout(() => $("toast").hidden = true, 3300);
}
function showDialog(title) {
  $("modalTitle").textContent = title;
  $("detail").showModal();
}
function details(r) {
  if (r.alert) return investigate(r);
  const body = $("modalBody");
  body.replaceChildren();
  const note = document.createElement("p");
  note.textContent = info(r)[2];
  body.append(note);
  const list = document.createElement("dl");
  for (const [label, value] of [
    ["Recorded", stamp(r.ts)], ["Source IP", r.source], ["Client family", r.client],
    ["Observation", info(r)[1]], ["KEX list entries", r.offers ?? "—"],
    ["Duration", r.duration + " ms"], ["Hits in 60s", r.recent],
    ["Rules", "No new alert"], ["Data", live ? "Local sensor" : "Simulated"]
  ]) {
    const dt = document.createElement("dt"), dd = document.createElement("dd");
    dt.textContent = label; dd.textContent = value; list.append(dt, dd);
  }
  body.append(list);
  const message = document.createElement("p");
  message.textContent = "No new rule fired on this event. A previous alert for the same pattern can silence repeats for 60 seconds.";
  const button = document.createElement("button");
  button.className = "primary"; button.textContent = "Show this IP";
  button.onclick = () => {
    $("query").value = r.source; $("type").value = "all"; alertsOnly = false;
    $("detail").close(); filter();
  };
  body.append(message, button);
  showDialog("Connection #" + r.id);
}

function spark(el, values, id) {
  const high = Math.max(1, ...values);
  const path = values.map((v, i) => (i ? "L" : "M") + (i * 108 / (values.length - 1)) + " " + (29 - 25 * v / high)).join("");
  el.setAttribute("viewBox", "0 0 108 34");
  el.setAttribute("preserveAspectRatio", "none");
  el.innerHTML = '<defs><linearGradient id="s' + id + '" x2="0" y2="1"><stop stop-color="currentColor" stop-opacity=".23"/><stop offset="1" stop-color="currentColor" stop-opacity="0"/></linearGradient></defs>' +
    '<path d="' + path + 'L108 34H0Z" fill="url(#s' + id + ')"/><path d="' + path + '" stroke="currentColor" stroke-width="1.6" fill="none" stroke-linejoin="round"/>';
}
function drawPlot() {
  if (!points) return;
  const {values, start, step} = points;
  const w = $("plot").clientWidth, h = $("plot").clientHeight;
  const max = Math.max(4, Math.ceil(Math.max(...values) / 4) * 4);
  const left = 30, width = w - left - 14, bottom = h - 28;
  const x = i => left + (i + .5) * width / values.length;
  const y = v => bottom - (bottom - 10) * v / max;
  const area = $("area");
  area.setAttribute("viewBox", [0, 0, w, h].join(" "));
  area.setAttribute("aria-label", "Connections per interval. Peak " + Math.max(...values) + ", total " + visible.length);
  let svg = '<defs><linearGradient id="shade" x2="0" y2="1"><stop stop-color="#44d8b3" stop-opacity=".31"/><stop offset="1" stop-color="#44d8b3" stop-opacity=".015"/></linearGradient></defs>';
  for (let i = 0; i <= 4; i++) {
    const value = i * max / 4, row = y(value);
    svg += '<path d="M' + left + ' ' + row + 'h' + width + '" stroke="#28374a" stroke-dasharray="3 4"/><text x="21" text-anchor="end" y="' + (row + 4) + '">' + value + '</text>';
  }
  const labels = w < 480 ? 3 : 6;
  for (let i = 0; i <= labels; i++) {
    const t = start + step * values.length * i / labels;
    const anchor = i === labels ? "end" : "middle";
    svg += '<text x="' + (left + width * i / labels) + '" y="' + (h - 5) + '" text-anchor="' + anchor + '">' + clock(t).slice(0,5) + '</text>';
  }
  let path = "M" + left + " " + y(values[0]);
  values.forEach((v, i) => path += "L" + x(i) + " " + y(v));
  path += "H" + (left + width);
  svg += '<path d="' + path + "V" + bottom + "H" + left + 'Z" fill="url(#shade)"/>' +
    '<path d="' + path + '" fill="none" stroke="#55dfc2" stroke-width="2.3" stroke-linejoin="round"/>' +
    '<circle cx="' + (left + width) + '" cy="' + y(values.at(-1)) + '" r="4" fill="#55dfc2" stroke="#101a27" stroke-width="1.5"/>';
  points.alarms.forEach((n,i) => {
    if (n) svg += '<circle cx="' + x(i) + '" cy="' + y(values[i]) + '" r="4.3" stroke="#101a27" stroke-width="1.8" fill="#ffb665"/>';
  });
  if (!visible.length) svg += '<text x="50%" y="46%" text-anchor="middle">No connections in this time range</text>';
  area.innerHTML = svg;
  area.onpointermove = e => {
    const offset = e.clientX - area.getBoundingClientRect().left;
    const i = Math.min(values.length - 1, Math.max(0, Math.floor((offset - left) / width * values.length)));
    const tip = $("tip");
    tip.textContent = clock(start + i * step) + " UTC · " + values[i] + " hits · " + points.alarms[i] + " open";
    tip.hidden = false;
    tip.style.left = Math.max(0, Math.min(w - tip.offsetWidth, offset - 95)) + "px";
  };
  area.onpointerleave = () => $("tip").hidden = true;
}
function donut() {
  let offset = 0, svg = '<circle cx="66" cy="66" r="55" fill="none" stroke="#223044" stroke-width="15"/>';
  $("legend").replaceChildren();
  for (const [key, [label, color]] of Object.entries(groups)) {
    const count = visible.filter(r => group(r) === key).length;
    const share = count * 100 / (visible.length || 1);
    if (key === "ssh") $("share").textContent = Math.round(share) + "%";
    if (count) {
      const length = share === 100 ? share : Math.max(share * .5, share - .75);
      svg += '<circle cx="66" cy="66" r="55" fill="none" pathLength="100" stroke="' + color + '" stroke-width="15" stroke-dasharray="' + length + ' 100" stroke-dashoffset="' + (-offset) + '"/>';
      offset += share;
    }
    const item = document.createElement("button");
    item.innerHTML = "<i></i>" + label + "<b>" + fmt(count) + "</b>";
    item.firstChild.style.backgroundColor = color;
    item.title = "View " + label + " in the log";
    item.onclick = () => {
      switchTab(false); $("type").value = key; alertsOnly = false; $("query").value = ""; filter();
      $("matches").scrollIntoView({block:"center", behavior:"smooth"});
    };
    $("legend").append(item);
  }
  $("ring").innerHTML = svg;
}
function refresh() {
  const range = Number($("range").value), start = now - range * 60000;
  const size = range === 1440 ? 48 : 30, step = (now - start) / size;
  visible = rows.filter(r => r.ts > start && r.ts <= now);
  const bins = Array.from({length:size}, () => []);
  visible.forEach(r => bins[Math.ceil((r.ts - start) / step) - 1].push(r));
  const counters = [
    list => list.length, list => new Set(list.map(r => r.source)).size,
    list => list.filter(greeting).length, list => list.filter(r => r.alert && !r.reviewed).length
  ];
  const lines = document.querySelectorAll(".spark");
  ["total", "unique", "hellos", "alerts"].forEach((id, i) => {
    $(id).textContent = fmt(counters[i](visible));
    spark(lines[i], bins.map(counters[i]), i);
  });
  points = {values: bins.map(counters[0]), alarms: bins.map(counters[3]), start, step};
  $("bucket").textContent = (step < 60000 ? "30 sec" : step / 60000 + " min") + " intervals";
  drawPlot(); donut(); renderLog(); renderCases();
}
function filter() { page = 0; renderLog(); }
function renderLog() {
  const q = $("query").value.trim().toLowerCase(), type = $("type").value;
  const exactIP = /^\d+\.\d+\.\d+\.\d+$/.test(q);
  filtered = visible.filter(r => {
    if (alertsOnly && !r.alert) return false;
    if (type !== "all" && type !== group(r)) return false;
    if (exactIP) return r.source === q;
    return r.source.includes(q) || r.client.toLowerCase().includes(q);
  });
  const pages = Math.max(1, Math.ceil(filtered.length / perPage));
  page = Math.min(page, pages - 1);
  const start = page * perPage, list = filtered.slice(start, start + perPage);
  $("only").setAttribute("aria-pressed", String(alertsOnly));
  $("matches").textContent = fmt(filtered.length);
  if (!inbox) $("export").disabled = !filtered.length;
  $("export").title = "Export all matching rows across all pages";
  const active = document.activeElement?.dataset.event;
  $("rows").replaceChildren();
  for (const r of list) {
    const tr = $("rows").insertRow();
    for (const text of [clock(r.ts), r.source, r.client]) tr.insertCell().textContent = text;
    const cell = tr.insertCell(), dot = document.createElement("i");
    dot.style.backgroundColor = groups[group(r)][1]; cell.append(dot, info(r)[1]);
    tr.insertCell().textContent = r.recent;
    tr.insertCell().innerHTML = r.alert ? '<span class="alert">' + icon("alert") + ruleShort(r) + '</span>' : '<span class="normal">Logged</span>';
    const button = document.createElement("button");
    button.className = "plain"; button.dataset.event = String(r.id);
    button.setAttribute("aria-label", "Details for connection " + r.id);
    button.innerHTML = icon("right");
    tr.insertCell().append(button);
    tr.onclick = () => details(r);
    if (button.dataset.event === active) button.focus({preventScroll:true});
  }
  $("empty").hidden = Boolean(list.length);
  if (!list.length) $("empty").innerHTML = visible.length ?
    "<strong>No matching connections</strong>Clear the search or change your filters." :
    "<strong>Waiting for activity</strong>Choose Run check above or switch to Demo to see simulated activity.";
  $("pageInfo").textContent = list.length ? fmt(start + 1) + "–" + fmt(start + list.length) + " of " + fmt(filtered.length) : "0 events";
  $("pageNo").textContent = page + 1 + " / " + pages;
  $("prev").disabled = !page; $("next").disabled = page + 1 === pages;
}
function exportLog() {
  const selected = inbox ? cases : filtered;
  const data = [["dataset","event_id","time_utc","source_ip","client","stage","kex_entries","duration_ms","hits_60s","alerts","status"]];
  for (const r of selected) data.push([live ? "local" : "synthetic",r.id,new Date(r.ts).toISOString(),r.source,r.client,r.stage,r.offers,r.duration,r.recent,ruleNames(r).join(" / "),r.alert ? (r.reviewed ? "reviewed" : "open") : ""]);
  const quote = v => {
    const s = String(v ?? "");
    return '"' + (/^[=+\-@\t\r\n]/.test(s) ? "'" : "") + s.replaceAll('"', '""') + '"';
  };
  const csv = data.map(row => row.map(quote).join(",")).join("\r\n");
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([csv], {type:"text/csv;charset=utf-8"}));
  link.download = (inbox ? "perch-alerts-" : "perch-events-") + (live ? "local-" : "demo-") + new Date(now).toISOString().slice(0,10) + ".csv";
  link.click(); setTimeout(() => URL.revokeObjectURL(link.href), 5000);
}

