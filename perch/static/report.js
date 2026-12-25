// Construct a static, printable summary. No scripts, notes or raw packets are copied.
function saveReport() {
  const snapshot = visible.slice();
  const alertRows = snapshot.filter(r => r.alert);
  const reviewed = alertRows.filter(r => r.reviewed).length;
  const sourceCounts = new Map();
  for (const r of snapshot) sourceCounts.set(r.source, 1+(sourceCounts.get(r.source)||0));
  const top = [...sourceCounts].sort((a,b) => b[1]-a[1])[0];
  const root = node("main");
  const mast = node("header");
  mast.append(node("b","","PERCH   /   SSH HONEYPOT"),node("span","",live ? "LOCAL LAB" : "SIMULATED DATA"));
  root.append(mast,node("h1","","Connection analysis"),
    node("p","meta",stamp(points.start) + "  —  " + stamp(now)));
  const summary = node("section");
  for (const [label, value] of [["Connections",snapshot.length],["Source IPs",sourceCounts.size],
      ["Open alerts",alertRows.length-reviewed],["Reviewed",reviewed]]) {
    const card = node("div");
    card.append(node("strong","",fmt(value)),node("span","",label));
    summary.append(card);
  }
  root.append(summary);
  if (top) {
    const text = top[0] + " was the most active source with " + fmt(top[1]) +
      " contacts (" + Math.round(100 * top[1] / snapshot.length) + "%). ";
    root.append(node("p","", text + fmt(snapshot.filter(greeting).length) + " contacts included an SSH greeting."));
  }
  const tests = snapshot.filter(r => r.client === "Perch test").length;
  if (live && tests) root.append(node("p","",fmt(tests) + " contacts carried the local test label."));
  root.append(node("h2","","Detection rules"));
  for (const rule of rules) {
    const count = alertRows.filter(r => r.alert & rule.bit).length;
    const entry = node("article");
    entry.append(node("b","",rule.title),node("span","",rule.why),node("b","",fmt(count)));
    root.append(entry);
  }
  root.append(node("p","meta","Counts are per rule. The same event can match multiple rules. Each rule has a 60-second cooldown per address."));
  root.append(node("h2","","Latest alerts"));
  if (!alertRows.length) root.append(node("p","","No alerts were recorded in this window."));
  else {
    const table = node("table"), header = table.createTHead().insertRow();
    for (const col of ["UTC","Source","Rule","Hits / 60s","Status"]) header.append(node("th","",col));
    const body = table.createTBody();
    for (const r of alertRows.slice(0,10)) {
      const tr = body.insertRow();
      for (const text of [new Date(r.ts).toISOString().slice(5,19).replace("T"," "),r.source,
          ruleNames(r).join(" + "),r.recent,r.reviewed ? "Reviewed" : "Open"]) tr.insertCell().textContent = text;
    }
    root.append(table);
    if (alertRows.length > 10) root.append(node("p","meta","Showing 10 of " + fmt(alertRows.length) + " alerts. Export the Alerts tab as CSV for all matching rows."));
  }
  root.append(node("footer","", (live ? "Local loopback observations. " : "All traffic in this exercise is simulated. ") +
    "Rule matches are signals for review. The sensor stops before authentication. This summary covers the selected time range, excluding private notes and ignoring table filters."));
  const style = `body{color:#16283c;font:15px/1.5 "Segoe UI",system-ui,sans-serif;margin:0;background:#e7edf2}
    main{max-width:900px;background:white;margin:24px auto;padding:36px 5%;box-sizing:border-box}
    header,article,section{display:flex;align-items:center;justify-content:space-between;gap:14px}
    header{font-size:12px;letter-spacing:1.3px;color:#10685e;border-bottom:2px solid #148a78;padding-bottom:14px}
    h1{font-size:30px;letter-spacing:-1px;margin:18px 0 0}h2{font-size:18px;margin:22px 0 8px;break-after:avoid}
    .meta,footer{color:#4d6275;font-size:13px;margin:5px 0 15px}section{margin:20px 0;flex-wrap:wrap}
    section div{flex:1;border-left:3px solid #138371;padding:0 10px}strong{font-size:25px;display:block}
    section span{white-space:nowrap;font-size:13px}article{font-size:13px;border-bottom:1px solid #e0e7ef;padding:8px 0}
    article b:first-child{width:28%}article span{flex:1}article b:last-child{color:#137363;font-size:18px}
    table{border-collapse:collapse;width:100%;font-size:12px}th,td{text-align:left;padding:7px 5px;border-bottom:1px solid #d9e2e9}
    th{color:#466373}tr,article{break-inside:avoid}footer{border-top:2px solid #128375;margin:24px 0 0;padding-top:12px}
    @media(max-width:590px){main{padding:14px;margin:0}table{font-size:10px;overflow-wrap:anywhere}section div{flex-basis:33%}header{font-size:10px}}
    @media print{body{background:white;font-size:11px}main{padding:0;margin:0 auto}h1{font-size:24px}h2{margin-top:14px}td,th{padding:4px}article,footer,.meta,table{font-size:11px}section{margin:14px 0}article{padding:4px 0}}`;
  const html = '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Perch · Connection analysis</title><style>' +
    style + '</style><body>' + root.outerHTML + '</body></html>';
  const link = node("a");
  link.href = URL.createObjectURL(new Blob([html],{type:"text/html;charset=utf-8"}));
  link.download = "Perch-" + (live ? "Local" : "Demo") + "-Report-" + new Date(now).toISOString().slice(0,10) + ".html";
  link.click(); setTimeout(() => URL.revokeObjectURL(link.href), 5000);
  toast("Report ready · Open the downloaded HTML to view or print");
}
