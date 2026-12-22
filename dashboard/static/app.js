// Alert text comes from the network, so an attacker may have written it.
// It only ever reaches the page through textContent, never as HTML.

const DETECTORS = { scan: "Port scan", arp: "ARP spoofing", icmp: "Ping flood", dns: "DNS tunnel" };
const KINDS = {
  vertical_syn: "SYN port scan", vertical_fin: "FIN port scan", vertical_null: "NULL port scan",
  vertical_xmas: "Xmas port scan", horizontal: "Sweep across hosts", mac_change: "MAC address changed",
  pinned_mismatch: "Pinned MAC mismatch", source_flood: "Ping flood", target_flood: "Ping flood, many sources",
  tunnel: "DNS tunnel",
};
const TECHNIQUES = {
  "T1046": "Network Service Discovery", "T1557.002": "ARP Cache Poisoning",
  "T1498.001": "Direct Network Flood", "T1071.004": "Application Layer Protocol: DNS",
};
const alerts = new Map();
const explanations = new Map();
let selected = null;

const $ = (id) => document.getElementById(id);
const clock = (iso) => new Date(iso).toLocaleTimeString([], { hour12: false });
const words = (name) => String(name).replaceAll("_", " ").replace(/^./, (c) => c.toUpperCase());

function el(tag, attributes = {}, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
  node.append(...children.map((c) => (c instanceof Node ? c : document.createTextNode(String(c)))));
  return node;
}

function svg(tag, attributes = {}, text) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
  if (text !== undefined) node.textContent = text;
  return node;
}

const severity = (a) => (a.severity === "high" ? "high" : "medium");
const title = (a) => KINDS[a.kind] ?? words(a.kind);

function visible() {
  const detector = $("filter-detector").value, level = $("filter-severity").value;
  const minutes = Number($("filter-time").value), text = $("filter-text").value.trim().toLowerCase();
  return [...alerts.values()].filter((a) =>
    (!detector || a.detector === detector) && (!level || severity(a) === level) &&
    (!minutes || Date.now() - Date.parse(a.last_seen) <= minutes * 60000) &&
    (!text || `${a.source} ${a.target}`.toLowerCase().includes(text)))
    .sort((a, b) => Date.parse(b.time) - Date.parse(a.time));
}

function drawTotals(shown) {
  $("total-open").textContent = shown.filter((a) => a.status !== "closed").length;
  $("total-high").textContent = shown.filter((a) => severity(a) === "high").length;
  $("total-all").textContent = shown.length;
}

function drawTable(shown) {
  const rows = shown.slice(0, 500).map((a) => {
    const row = el("tr", { tabindex: "0", "data-id": a.id, "aria-selected": String(a.id === selected) },
      el("td", {}, el("span", { class: `severity ${severity(a)}` }, words(severity(a)))),
      el("td", {}, title(a)), el("td", {}, a.source), el("td", {}, a.target),
      el("td", { class: "number" }, Number(a.count).toLocaleString()), el("td", {}, clock(a.time)));
    row.addEventListener("click", () => select(a.id));
    row.addEventListener("keydown", (e) => { if (e.key === "Enter") select(a.id); });
    return row;
  });
  document.querySelector("#alerts tbody").replaceChildren(...rows);
  $("empty").hidden = shown.length > 0;
}

function drawTimeline(shown) {
  const width = Math.max(320, $("chart").clientWidth), left = 104, right = 14, lane = 30, top = 6;
  const names = Object.keys(DETECTORS), bottom = top + lane * names.length;
  const root = svg("svg", { viewBox: `0 0 ${width} ${bottom + 24}`, height: bottom + 24 });
  names.forEach((name, i) => {
    const y = top + lane * (i + 0.5);
    root.append(svg("line", { class: "lane", x1: left, x2: width - right, y1: y, y2: y }),
      svg("text", { x: 0, y: y + 4 }, DETECTORS[name]));
  });
  if (shown.length) {
    let from = Math.min(...shown.map((a) => Date.parse(a.time))), to = Math.max(...shown.map((a) => Date.parse(a.last_seen)));
    const margin = Math.max(5000, (to - from) * 0.04);
    from -= margin; to += margin;
    const x = (t) => left + ((t - from) / (to - from)) * (width - left - right);
    const ticks = width < 560 ? 2 : 4;
    for (let i = 0; i <= ticks; i++) {
      const t = from + ((to - from) * i) / ticks;
      root.append(svg("line", { class: "tick", x1: x(t), x2: x(t), y1: top, y2: bottom }),
        svg("text", { x: x(t), y: bottom + 18, "text-anchor": i === 0 ? "start" : i === ticks ? "end" : "middle" }, clock(t)));
    }
    for (const a of [...shown].reverse()) {
      const row = names.indexOf(a.detector);
      if (row < 0) continue;
      const start = x(Date.parse(a.time)), size = Math.max(10, x(Date.parse(a.last_seen)) - start), y = top + lane * (row + 0.5);
      const mark = svg("g", { class: `mark ${severity(a)}${a.id === selected ? " selected" : ""}`, tabindex: "0", role: "button", "data-id": a.id,
        "aria-label": `${title(a)}, ${words(severity(a))} severity, ${clock(a.time)}` });
      mark.append(svg("rect", { class: "bar", x: start - 5, y: y - 6, width: size, height: 12, rx: 4 }),
        svg("rect", { class: "hit", x: start - 12, y: y - 14, width: size + 14, height: 28 }));
      const show = () => tooltip(a, start, y);
      mark.addEventListener("click", () => select(a.id));
      mark.addEventListener("keydown", (e) => { if (e.key === "Enter") select(a.id); });
      mark.addEventListener("pointerenter", show);
      mark.addEventListener("focus", show);
      mark.addEventListener("pointerleave", () => { $("tooltip").hidden = true; });
      mark.addEventListener("blur", () => { $("tooltip").hidden = true; });
      root.append(mark);
    }
  }
  $("chart").replaceChildren(root);
}

function tooltip(a, x, y) {
  const box = $("tooltip");
  box.replaceChildren(el("strong", {}, title(a)), el("br"), `${String(a.source).slice(0, 60)} to ${String(a.target).slice(0, 60)}`,
    el("br"), `${words(severity(a))}, count ${a.count}, ${clock(a.time)}`);
  box.hidden = false;
  box.style.left = `${Math.min(x + 18, $("timeline").clientWidth - box.offsetWidth - 10)}px`;
  box.style.top = `${$("chart").offsetTop + y + 16}px`;
}

function facts(pairs) {
  return el("dl", {}, ...pairs.flatMap(([name, value]) => [el("dt", {}, name),
    el("dd", {}, value instanceof Node ? value : Array.isArray(value) ? value.join(", ") : value)]));
}

function drawDetail() {
  const a = alerts.get(selected);
  if (!a) return;
  const technique = el("span", {}, String(a.attack_id));
  if (TECHNIQUES[a.attack_id]) {
    technique.replaceChildren(el("a", { href: `https://attack.mitre.org/techniques/${a.attack_id.replace(".", "/")}/`,
      target: "_blank", rel: "noreferrer" }, `${a.attack_id} ${TECHNIQUES[a.attack_id]}`));
  }
  const limit = a.threshold ?? {};
  $("detail").replaceChildren(
    el("h2", {}, "Details"), el("p", { class: "title" }, title(a)),
    facts([["Severity", el("span", { class: `severity ${severity(a)}` }, words(severity(a)))], ["Status", words(a.status)],
      ["Source", a.source], ["Target", a.target], ["Count", Number(a.count).toLocaleString()],
      ["First seen", clock(a.time)], ["Last seen", clock(a.last_seen)], ["ATT&CK", technique]]),
    el("h3", {}, "Evidence"), facts(Object.entries(a.evidence ?? {}).map(([k, v]) => [words(k), v])),
    el("h3", {}, "Threshold that fired"),
    el("p", {}, `${limit.name}: ${limit.value}${limit.window_seconds ? ` in ${limit.window_seconds} seconds` : ""}${
      limit.min_entropy_bits ? `, averaging at least ${limit.min_entropy_bits} bits of randomness` : ""}`),
    drawExplanation(a));
}

function drawExplanation(a) {
  const box = el("div", { id: "explanation" }), state = explanations.get(a.id);
  if (!state || state.waiting || state.error) {
    const button = el("button", { type: "button" }, state?.waiting ? "Explaining" : "Explain");
    button.disabled = Boolean(state?.waiting);
    button.addEventListener("click", () => explain(a.id));
    box.append(button);
    if (state?.error) box.append(el("p", { class: "error" }, state.error));
    return box;
  }
  const list = (items) => el("ul", {}, ...items.map((i) => el("li", {}, i)));
  box.append(el("h2", {}, "What this probably means"), el("p", {}, state.what_happened),
    el("h3", {}, `Confidence: ${state.confidence}`), el("p", {}, state.confidence_reason),
    el("h3", {}, "Harmless explanations"), list(state.harmless_explanations),
    el("h3", {}, "What to check next"), list(state.next_checks),
    el("p", { class: "origin" }, state.origin === "claude" ? "Written by Claude from this alert's fields. Check it before acting."
      : "Saved example for this kind of alert. It was not written about this one."));
  return box;
}

async function explain(id) {
  explanations.set(id, { waiting: true });
  drawDetail();
  try {
    const reply = await fetch(`/api/alerts/${encodeURIComponent(id)}/explain`, { method: "POST", headers: { "X-NIDS": "1" } });
    const body = await reply.json();
    explanations.set(id, reply.ok ? body : { error: body.detail });
  } catch {
    explanations.set(id, { error: "Could not reach the dashboard server." });
  }
  if (selected === id) drawDetail();
}

function select(id) {
  selected = id;
  draw();
  drawDetail();
}

function draw() {
  const shown = visible(), focused = document.activeElement?.dataset?.id;
  const area = document.activeElement?.closest("#alerts, #chart")?.id;
  drawTotals(shown);
  drawTable(shown);
  drawTimeline(shown);
  // Redrawing replaces the rows, so give the keyboard user their place back.
  if (focused && area) document.querySelector(`#${area} [data-id="${CSS.escape(focused)}"]`)?.focus();
}

const stream = new EventSource("/api/stream");
stream.onopen = () => { $("connection").textContent = "Live"; $("connection").className = "live"; };
stream.onerror = () => { $("connection").textContent = "Reconnecting"; $("connection").className = ""; };
stream.onmessage = (event) => {
  let selectedChanged = false;
  for (const a of JSON.parse(event.data)) {
    alerts.set(a.id, a);
    selectedChanged ||= a.id === selected;
  }
  draw();
  if (selectedChanged) drawDetail();
};
$("filters").addEventListener("input", draw);
$("filters").addEventListener("submit", (e) => e.preventDefault());
window.addEventListener("resize", draw);
draw();
