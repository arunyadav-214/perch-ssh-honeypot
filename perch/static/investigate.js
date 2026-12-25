// One event may match multiple rules. The queue groups these into one review.
const rules = [
  {bit: 1, title: "Connection burst", short: "Burst", icon: "network",
   why: "At least 5 connections ended within 60 seconds.",
   check: "Check for an expected retry loop or a local sensor test."},
  {bit: 2, title: "Repeated malformed input", short: "Malformed", icon: "alert",
   why: "At least 3 greetings or initial packets had an unexpected format within 60 seconds.",
   check: "Compare client labels. A misconfigured or incompatible client can cause this."},
  {bit: 4, title: "Mixed protocols", short: "Mixed", icon: "source",
   why: "SSH, HTTP and TLS appeared from one address within 60 seconds.",
   check: "Check whether a monitoring tool tried several protocols on the same port."}
];
const triggered = r => rules.filter(rule => r.alert & rule.bit);
const ruleNames = r => triggered(r).map(rule => rule.title);
const ruleShort = r => triggered(r).map(rule => rule.short).join(" + ");
let inbox = true, cases = [], casePage = 0, revision = -1, lastResult = null;
const caseLimit = 6;

function node(tag, cls, text) {
  const item = document.createElement(tag);
  if (cls) item.className = cls;
  if (text !== undefined) item.textContent = text;
  return item;
}
function actionButton(label, fn, cls="") {
  const btn = node("button", cls, label);
  btn.onclick = fn;
  return btn;
}
function switchTab(showAlerts) {
  inbox = showAlerts;
  $("alertsTab").setAttribute("aria-pressed", String(inbox));
  $("eventsTab").setAttribute("aria-pressed", String(!inbox));
  $("inbox").hidden = !inbox;
  $("eventLog").hidden = inbox;
  $("export").disabled = !(inbox ? cases : filtered).length;
}
function clearCases() {
  $("sourceQ").value = "";
  $("rule").value = "0";
  $("reviewFilter").value = "all";
  casePage = 0;
}
function renderCases() {
  const source = $("sourceQ").value.trim(), bit = Number($("rule").value);
  const status = $("reviewFilter").value;
  const alerts = visible.filter(r => r.alert);
  const active = document.activeElement?.dataset.caseId;
  cases = alerts.filter(r =>
    (!bit || (bit & r.alert)) && r.source.includes(source) &&
    (status === "all" || Boolean(r.reviewed) === (status === "done")));
  $("caseCount").textContent = fmt(alerts.length);
  $("eventCount").textContent = fmt(visible.length);
  $("resetCases").hidden = !source && !bit && status === "all";
  $("report").disabled = !visible.length;
  const root = $("caseRows");
  root.replaceChildren();
  const pages = Math.max(1, Math.ceil(cases.length / caseLimit));
  casePage = Math.min(casePage, pages - 1);
  const start = casePage * caseLimit, items = cases.slice(start, start + caseLimit);
  for (const r of items) {
    const button = actionButton("", () => investigate(r), "case");
    button.dataset.caseId = String(r.id);
    const symbol = node("span", "signal signal" + triggered(r)[0].bit);
    symbol.innerHTML = icon(triggered(r)[0].icon);
    const name = node("span", "caseTitle");
    name.append(node("strong", "", ruleNames(r).join(" + ")),
                node("small", "", r.recent + " contacts in 60s" + (r.note ? " · Note saved" : "")));
    const statusTag = node("span", r.reviewed ? "closed" : "open", r.reviewed ? "Reviewed" : "Open");
    const arrow = node("span", "arrow");
    arrow.innerHTML = icon("right");
    const time = node("span", "caseTime", clock(r.ts) + " UTC");
    time.title = stamp(r.ts);
    button.append(symbol, name, node("span", "src", r.source), time, statusTag, arrow);
    root.append(button);
    if (button.dataset.caseId === active) button.focus({preventScroll:true});
  }
  if (!items.length) {
    const empty = node("div", "caseEmpty");
    empty.append(node("strong", "", alerts.length ? "No matching alerts" : "No alerts in this time range"));
    if (alerts.length) {
      empty.append(actionButton("Clear filters", () => {clearCases();renderCases();}, "plain"));
    } else {
      empty.append(node("span", "", live ? "Run a check above to try the burst rule on this computer." :
        "Run the demo above to see all three rules."));
    }
    root.append(empty);
  }
  $("caseInfo").textContent = cases.length ? fmt(start+1) + "–" + fmt(start+items.length) + " of " + fmt(cases.length) : "0 alerts";
  $("casePage").textContent = (casePage+1) + " / " + pages;
  $("casePrev").disabled = casePage === 0;
  $("caseNext").disabled = casePage+1 === pages;
  if (inbox) $("export").disabled = !cases.length;
}

function evidenceFor(r) {
  return rows.filter(e => e.source === r.source && e.ts > r.ts - 60000 &&
    e.ts <= r.ts && e.id <= r.id);
}
function investigate(r) {
  const body = $("modalBody");
  body.replaceChildren();
  const events = evidenceFor(r);
  const sub = node("div", "caseSub", r.source + "  ·  " + stamp(r.ts));
  const status = node("span", r.reviewed ? "closed" : "open", r.reviewed ? "Reviewed" : "Open");
  sub.append(status);
  body.append(sub);
  for (const rule of triggered(r)) {
    body.append(node("p", "reason", rule.why + " " + rule.check));
  }
  body.append(node("h3", "", "Evidence · " + r.recent + " contacts in 60 seconds"));
  const line = node("div", "evidence");
  for (const e of events.slice(0, 25)) {
    const event = node("div", e.id === r.id ? "hit" : "");
    event.append(node("time", "", clock(e.ts)), node("span", "", info(e)[1]), node("span", "", e.client));
    line.append(event);
  }
  body.append(line);
  if (r.offers !== null) body.append(node("small", "privacy",
      "Trigger event · " + r.offers + " KEX list entries · " + r.duration + " ms"));
  if (events.length > 25 || events.length < r.recent) {
    body.append(node("small", "", "Showing the latest " + Math.min(25,events.length) + " retained contacts for this alert."));
  }
  const input = node("textarea");
  input.id = "note"; input.maxLength = 240; input.rows = 2;
  input.placeholder = "What did you find? Avoid sensitive information.";
  input.value = r.note;
  const label = node("label", "noteLabel", "Review note (optional)");
  label.htmlFor = input.id;
  const hint = node("small", "privacy", live ?
    "Saved on this computer. Notes stay out of reports and CSV." :
    "Demo reviews last until reload. Replaying resets the six example events.");
  const feedback = node("div", "saveError");
  feedback.setAttribute("role","alert");
  const controls = node("div", "reviewActions");
  const inspect = actionButton("View source", () => {
    $("detail").close(); $("query").value = r.source; $("type").value = "all";
    alertsOnly = false; filter(); switchTab(false);
    $("records").scrollIntoView({block:"start"});
  }, "plain");
  const saveNote = actionButton("Save note", () => save(Boolean(r.reviewed)));
  const mark = actionButton(r.reviewed ? "Reopen" : "Mark reviewed", () => save(!r.reviewed), "primary");
  mark.id = "markReviewed";
  controls.append(inspect, saveNote, mark);
  body.append(label, input, hint, feedback, controls);
  showDialog(ruleNames(r).join(" + "));
  $("detail").scrollTop = 0;
  async function save(reviewed) {
    const note = input.value.trim();
    saveNote.disabled = mark.disabled = input.disabled = true;
    feedback.textContent = "";
    try {
      if (live) {
        const res = await fetch("/api/review", {
          method:"POST", headers:{"Content-Type":"application/json","X-Perch-Review":"save"},
          body:JSON.stringify({id:r.id, revision:r.revision, reviewed, note}),
          signal:AbortSignal.timeout(5000)
        });
        if (res.status === 409) {
          feedback.textContent = "This alert changed or expired. Copy your note, close this window and reopen the alert.";
          await poll(true);
          return;
        }
        if (!res.ok) throw new Error();
        await poll(true);
      } else {
        r.note = note; r.reviewed = Number(reviewed); r.revision++;
        refresh();
      }
      if ($("modalBody").contains(input)) $("detail").close();
      toast(reviewed ? "Review saved" : "Saved · Alert open");
    } catch {
      feedback.textContent = "Could not confirm the save. Check the local service and reopen the alert.";
    } finally {
      saveNote.disabled = mark.disabled = input.disabled = false;
    }
  }
}
function help() {
  const body = $("modalBody");
  body.replaceChildren();
  body.append(node("h3","","1. Generate activity"), node("p","", live ?
    "Run check sends five labeled test greetings to this computer only. Each one appears as Perch test. A second check within a minute may reuse the existing burst alert." :
    "Run demo replays six simulated connections from 192.0.2.117. No network traffic is sent."));
  if (live) body.append(actionButton("Send just one test", () => {
    $("detail").close(); runExercise(1);
  }));
  body.append(node("h3","","2. Review the evidence"),
    node("p","","Choose an alert to see the previous 60 seconds for that source. Save a note or mark it reviewed. A match does not prove an attack."));
  for (const rule of rules) {
    const text = node("p");
    text.append(node("strong","",rule.title + ". "), rule.why);
    body.append(text);
  }
  body.append(node("p","","Each rule waits 60 seconds between alerts for the same IP. A single row can carry several rules. Orange points on the chart mark intervals with open alerts."),
    node("h3","","3. Save your work"),
    node("p","","Save report downloads an HTML summary for the selected time range. Open it and press Ctrl+P to print. CSV exports the current tab and its filters. Neither export includes review notes."),
    node("h3","","What the sensor sees"),
    node("p","","The live sensor listens on IPv4 loopback and closes before login. Client names are self-reported. SSH greetings include those followed by malformed packets, while the ring groups these as malformed."));
  showDialog("How Perch works");
}
