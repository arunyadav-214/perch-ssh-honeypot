let polling = null;
async function poll(force=false) {
  if (polling) {
    await polling;
    if (!force) return;
  }
  polling = readState();
  try { await polling; } finally { polling = null; }
}
async function readState() {
  try {
    const res = await fetch("/api/events", {
      headers:{"X-Perch-Last":String(last),"X-Perch-Revision":String(revision)},
      signal:AbortSignal.timeout(5000)
    });
    if (!res.ok) throw new Error();
    const data = await res.json();
    if (data.rows) {
      if (!running && last >= 0 && data.rows.some(r => r.id > last && r.alert)) toast("New alert · Open Alerts to review");
      rows = data.rows;
    }
    last = data.last; revision = data.revision; now = data.now; online = true;
    $("state").textContent = "Listening on 127.0.0.1:" + BOOT.port + " · " + clock(now) + " UTC";
    $("stateDot").className = "";
    const warnings = [];
    if (data.dropped || data.errors) warnings.push(data.dropped + " over capacity · " + data.errors + " storage errors");
    if (rows.length >= 10000) warnings.push("Only the latest 10,000 events are retained.");
    $("warning").hidden = !warnings.length;
    $("warning").textContent = warnings.join(" · ");
    refresh();
  } catch {
    online = false;
    $("state").textContent = "Sensor unavailable · Last snapshot paused";
    $("stateDot").className = "warn";
    last = revision = -1;
  } finally {
    $("run").disabled = running || (!online && lastResult === null);
    $("again").disabled = running || !online;
  }
}
function guide(title, description, label, symbol="play") {
  $("guideTitle").textContent = title;
  $("guideText").textContent = description;
  $("runText").textContent = label;
  $("run").querySelector("use").setAttribute("href","#i-" + symbol);
}
function guideStart() {
  lastResult = null;
  $("again").hidden = true;
  $("steps").replaceChildren();
  if (live) guide("Test your sensor", "Send five test greetings to this computer to check the burst rule.", "Run check");
  else guide("Try a guided investigation", "Replay six simulated connections and see why three alerts fire.", "Run demo");
}
const wait = ms => new Promise(resolve => setTimeout(resolve,ms));
async function runExercise(amount=live ? 5 : 6) {
  if (running) return;
  running = true; $("run").disabled = true;
  $("again").hidden = true;
  lastResult = null;
  clearCases(); switchTab(true);
  const steps = $("steps");
  steps.replaceChildren();
  for (let i=0; i<amount; i++) steps.append(node("span", ""));
  try {
    if (!live) {
      rows = rows.filter(r => r.id <= BOOT.rows[0].id);
      now = BOOT.now;
    }
    const previousId = last;
    for (let i = 0; i < amount; i++) {
      guide(live ? "Checking the local listener" : "Replaying sample activity",
        live ? "Sending labeled test greetings to 127.0.0.1" : info(BOOT.burst[i])[1] + " from 192.0.2.117",
        (i+1) + " of " + amount, "network");
      if (live) {
        const res = await fetch("/api/test", {method:"POST", headers:{"X-Perch-Test":"one"}, signal:AbortSignal.timeout(5000)});
        if (!res.ok) throw new Error();
        await poll(true);
        if (!online) throw new Error();
      } else {
        const r = {...BOOT.burst[i]};
        rows.unshift(r); now = r.ts;
        $("state").textContent = "Simulated activity · " + stamp(now);
        refresh();
      }
      steps.children[i].className = "done";
      await wait(live ? 735 : 585);
    }
    if (live && rows.filter(r => r.id > previousId && r.client === "Perch test").length < amount) throw new Error();
    if (amount === 1) {
      guideStart(); toast("One local test recorded"); switchTab(false);
      alertsOnly = false; $("type").value = "all"; $("query").value = ""; filter();
      return;
    }
    const result = live ? rows.find(r => r.source === "127.0.0.1" && (r.alert & 1) && r.ts > now - 66000) :
      rows.find(r => r.source === "192.0.2.117" && r.alert);
    if (!result) throw new Error();
    lastResult = result.id;
    clearCases(); renderCases(); switchTab(true);
    $("again").hidden = false;
    guide(live ? "Check complete · 5 test connections" : "Demo complete · 3 alerts",
      live ? (result.id > previousId ? "The connection burst rule fired. Inspect the local test events." :
        "The rule was in cooldown. Review the preceding burst alert.") :
        "Mixed protocols, a burst and malformed input came from one sample address.",
      "Review alert", "right");
  } catch {
    guideStart();
    guide("Check interrupted", "Ensure the local service is running. Wait a few seconds and try again.", "Try again");
  } finally {
    running = false;
    $("run").disabled = live && !online;
    $("again").disabled = live && !online;
  }
}

$("range").onchange = () => { page = casePage = 0; refresh(); };
$("query").oninput = filter;
$("type").onchange = filter;
$("only").onclick = () => { alertsOnly = !alertsOnly; filter(); };
$("prev").onclick = () => { page--; renderLog(); };
$("next").onclick = () => { page++; renderLog(); };
$("casePrev").onclick = () => { casePage--; renderCases(); };
$("caseNext").onclick = () => { casePage++; renderCases(); };
$("alertsTab").onclick = () => switchTab(true);
$("eventsTab").onclick = () => switchTab(false);
$("resetCases").onclick = () => {clearCases(); renderCases();};
$("sourceQ").oninput = $("rule").onchange = $("reviewFilter").onchange = () => {casePage = 0;renderCases();};
$("again").onclick = () => runExercise();
$("run").onclick = () => {
  const current = rows.find(r => r.id === lastResult);
  if (current) investigate(current);
  else runExercise();
};
$("export").onclick = exportLog;
$("report").onclick = saveReport;
$("help").onclick = help;
$("close").onclick = () => $("detail").close();
$("detail").onclick = event => {
  if (event.target === $("detail")) {
    const box = $("detail").getBoundingClientRect();
    if (event.clientX < box.left || event.clientX > box.right || event.clientY < box.top || event.clientY > box.bottom) $("detail").close();
  }
};
new ResizeObserver(drawPlot).observe($("plot"));
document.querySelector("nav").hidden = offline;
$("offline").hidden = !offline;
$(live ? "liveLink" : "demoLink").className = "active";
$("foot").textContent = live ? "Local only · Last 10,000 contacts" : "Synthetic data · No live events shown";
guideStart(); switchTab(true);
if (live) {
  $("run").disabled = $("report").disabled = true;
  poll(); setInterval(() => poll(), 3000);
} else {
  document.title = "Perch · SSH honeypot demo";
  $("stateDot").className = "demo";
  $("state").textContent = "Simulated activity · " + stamp(now);
  refresh();
}
