// Alert text comes from the network, so an attacker may have written it.
// It only ever reaches the page through textContent, never as HTML.

const KINDS = {  // full name, short name for the timeline
  vertical_syn: ["SYN port scan", "SYN"], vertical_fin: ["FIN port scan", "FIN"], vertical_null: ["NULL port scan", "NULL"],
  vertical_xmas: ["Xmas port scan", "Xmas"], horizontal: ["Sweep across hosts", "Sweep"],
  mac_change: ["MAC address changed", "MAC change"], pinned_mismatch: ["Pinned MAC mismatch", "Pinned MAC"],
  source_flood: ["Ping flood", "One source"], target_flood: ["Ping flood, many sources", "Many sources"],
  tunnel: ["DNS tunnel", "Tunnel"],
};
const TECHNIQUES = {
  "T1046": "Network Service Discovery", "T1557.002": "ARP Cache Poisoning",
  "T1498.001": "Direct Network Flood", "T1071.004": "Application Layer Protocol: DNS",
};
// The evidence field each detector compares with its limit, and what it counts.
const OBSERVED = {
  distinct_ports_in_window: "Ports tried", failed_hosts_in_window: "Hosts it could not reach",
  echo_requests_in_window: "Pings", unique_subdomains_in_window: "Different names", changes_in_window: "MAC changes",
};
const LIST_ROWS = 500, SAMPLES = 10, HIGHLIGHT_MS = 2000, REST_MS = 4000;
const TITLE = document.title;
const MAX_LABELS = 12;  // in a busier lane, only the selected mark is labelled

const alerts = new Map();        // id -> latest state
const explanations = new Map();  // id -> { waiting } or { error } or { answer, open }
const fresh = new Set();         // ids to highlight, for a moment
const held = new Set();          // ids whose rows wait until the mouse leaves the list or rests
const rows = new Map();          // id -> its table row
const opened = new Set();        // long texts the reader asked to see in full
const filter = { detector: "", severity: "", minutes: "", text: "" };
let selected = null;   // id
let picked = false;    // until the reader picks an alert, the newest one stays selected
let loaded = false;    // the first message has arrived
let paysClaude = null; // does Explain ask Claude, or show a saved example?
let following = null;  // the file or folder the server reads alerts from
let unseen = 0;        // alerts that arrived while the tab was in the background
let drawn = null;      // the alert the detail pane shows

// --- small helpers ---

const $ = (id) => document.getElementById(id);
const own = (table, key) => (Object.hasOwn(table, key) ? table[key] : undefined);
const narrow = (width) => matchMedia(`(max-width: ${width}px)`).matches;
const num = (n) => (typeof n === "number" ? n.toLocaleString() : "unknown");
const count = (n, one, more = `${one}s`) => `${num(n)} ${n === 1 ? one : more}`;
// Characters that are invisible, or that reorder the text around them, are spelled out as \x1b or \u202e.
const plain = (value) => String(value ?? "unknown").replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{DI}]/gu, (c) => {
  const code = c.codePointAt(0).toString(16);
  return code.length > 2 ? `\\u${code.padStart(4, "0")}` : `\\x${code.padStart(2, "0")}`;
});
const words = (name) => plain(name).replaceAll("_", " ").replace(/^./, (c) => c.toUpperCase());
const cut = (value, start = 40, end = 16) => {  // keeps both ends, because the end of a domain matters most
  const full = plain(value);
  return full.length <= start + end + 4 ? full : `${full.slice(0, start)}…${full.slice(-end)}`;
};

function put(node, attributes, children) {
  for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, value);
  node.append(...children.map((c) => (c instanceof Node ? c : document.createTextNode(String(c)))));
  return node;
}
const el = (tag, attributes = {}, ...children) => put(document.createElement(tag), attributes, children);
const svg = (tag, attributes = {}, ...children) => put(document.createElementNS("http://www.w3.org/2000/svg", tag), attributes, children);
const mono = (text) => el("span", { class: "mono" }, text);
const button = (label, click, attributes = {}) => {
  const node = el("button", { type: "button", ...attributes }, label);
  node.addEventListener("click", click);
  return node;
};

const drawnAs = new WeakMap();  // node -> a copy of it as it was drawn

/** Replaces only the children that changed, so focus and selected text survive an update. What stays keeps
 *  its click handlers too, so this is only for the same alert, and what a handler uses must show in the node. */
function patch(box, children) {
  children.forEach((child, i) => {
    const node = child instanceof Node ? child : document.createTextNode(child), old = box.childNodes[i];
    if (old && drawnAs.get(old)?.isEqualNode(node)) return;
    drawnAs.set(node, node.cloneNode(true));
    if (old) old.replaceWith(node); else box.append(node);
  });
  while (box.childNodes.length > children.length) box.lastChild.remove();
}

function long(value) {
  const full = plain(value);
  if (full.length <= 160 || opened.has(full)) return full;
  const node = el("span", { "data-full": full }, `${full.slice(0, 160)}… `);
  node.append(button(`Show all ${num(full.length)} characters`, () => {
    opened.add(full);
    node.replaceChildren(full);
    $("detail").focus({ preventScroll: true });  // the button that had the focus is gone
  }, { class: "quiet" }));
  return node;
}

const severity = (a) => (a.severity === "high" ? "high" : "medium");
// The sensor writes an alert when it is raised, when it gets worse and when it closes, and nothing in between.
const LAST_WRITTEN = { open: "it was raised", escalated: "it became high severity" };
const isOpen = (a) => own(LAST_WRITTEN, a.status) !== undefined;
const title = (a) => own(KINDS, a.kind)?.[0] ?? cut(words(a.kind));
const address = (value) => (value === "multiple" ? value : mono(cut(value)));

/** An address for a narrow column. It is shortened in the middle, so its end always shows. */
function fitted(value) {
  const full = cut(value);
  if (value === "multiple" || full.length <= 16) return address(value);
  return el("span", { class: "mono" }, el("span", { class: "start" }, full.slice(0, -12)), full.slice(-12));
}

// Severity always has a shape as well as a colour.
const shape = (level, x = 8, y = 8, r = 6) => (level === "high"
  ? svg("path", { class: `shape ${level}`, d: `M${x} ${y - r - 1}L${x + r + 1} ${y + r - 0.5}H${x - r - 1}Z` })
  : svg("circle", { class: `shape ${level}`, cx: x, cy: y, r }));
const icon = (level) => svg("svg", { viewBox: "0 0 16 16", "aria-hidden": "true" }, shape(level));

const clock = (t) => new Date(t).toLocaleTimeString([], { hour12: false });
const minute = (t) => new Date(t).toLocaleTimeString([], { hour12: false, hour: "2-digit", minute: "2-digit" });
const day = (t) => new Date(t).toLocaleDateString([], { month: "short", day: "numeric" });
const today = (t) => new Date(t).toDateString() === new Date().toDateString();
const when = (t) => (Number.isNaN(t) ? "unknown" : today(t) ? clock(t) : `${day(t)} ${clock(t)}`);
const duration = (ms) => (ms < 1000 ? "under a second" : ms < 120000 ? count(Math.round(ms / 1000), "second")
  : ms < 7200000 ? count(Math.round(ms / 60000), "minute") : count(Math.round(ms / 3600000), "hour"));

// --- filters ---

const inTime = (a) => !filter.minutes || Date.now() - a.end <= filter.minutes * 60000;
const matches = (a) => (!filter.severity || severity(a) === filter.severity) && inTime(a) &&
  (!filter.text || `${a.source} ${a.target}`.toLowerCase().includes(filter.text));
const inLane = (a) => !filter.detector || a.detector === filter.detector;
const newestFirst = (a, b) => (b.start || 0) - (a.start || 0);

function clearFilters() {
  for (const name of Object.keys(filter)) filter[name] = "";
  $("search").value = "";
  draw();
}

// --- timeline ---

const STEPS = [1, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 10800, 21600, 43200, 86400, 172800, 604800, 2592000, 31536000]
  .map((seconds) => seconds * 1000);

/** Marks too close to tell apart become one, which keeps a busy lane readable and quick to draw. */
function group(list, x) {
  const groups = [];
  for (const a of list) {
    const last = groups.at(-1);
    if (last && x(a.start) - x(last.start) < 13) {
      last.members.push(a);
      last.end = Math.max(last.end, a.end);
      last.open ||= isOpen(a);
      if (severity(a) === "high") last.level = "high";
    } else groups.push({ members: [a], start: a.start, end: a.end, open: isOpen(a), level: severity(a) });
  }
  return groups;
}

function drawTimeline() {
  const lanes = [...document.querySelectorAll(".lane")], names = lanes.map((b) => b.dataset.detector);
  const lane = parseInt(getComputedStyle(document.documentElement).getPropertyValue("--lane"), 10);
  const stacked = narrow(600), width = Math.max(200, $("chart").clientWidth);
  const left = 8, right = 16, bottom = lane * names.length, middle = (i) => lane * i + (stacked ? 42 : Math.round(lane * 0.6));
  const list = [...alerts.values()].filter((a) => inTime(a) && a.start <= a.end).sort((a, b) => a.start - b.start);
  const root = svg("svg", { height: bottom + 30, viewBox: `0 0 ${width} ${bottom + 30}`, role: "img" });
  root.append(...names.map((_, i) => svg("line", { class: "rule", x1: 0, x2: width, y1: middle(i), y2: middle(i) })),
    svg("line", { class: "rule", x1: 0, x2: width, y1: bottom + 0.5, y2: bottom + 0.5 }));
  $("chart").replaceChildren(root);
  lanes.forEach((label, i) => {
    label.setAttribute("aria-pressed", String(filter.detector === names[i]));
    label.querySelector("span").textContent = num([...alerts.values()].filter((a) => a.detector === names[i] && matches(a)).length);
  });
  if (!list.length) return root.setAttribute("aria-label", "No alerts to draw");

  let from = list[0].start, to = list.reduce((latest, a) => Math.max(latest, a.end), 0);
  const margin = Math.max(3000, (to - from) * 0.03);
  from -= margin; to += margin;
  root.setAttribute("aria-label", `${list.length} alerts from ${when(from + margin)} to ${when(to - margin)}. The list below has each one.`);
  const x = (t) => left + ((t - from) / (to - from)) * (width - left - right);
  const current = alerts.get(selected), cursor = current && current.start >= from ? x(current.start) : null;
  const days = to - from > 72000000, cursorText = cursor === null ? "" : days ? `${day(current.start)} ${minute(current.start)}` : clock(current.start);
  const cursorWidth = cursorText.length * 7.3 + 10, cursorX = Math.min(Math.max(cursor, cursorWidth / 2), width - cursorWidth / 2);

  // Ticks fall on round local times.
  const space = days ? 118 : 92, step = STEPS.find((s) => x(from + s) - left >= space) ?? STEPS.at(-1);
  const zone = new Date(from).getTimezoneOffset() * 60000, small = step / 5;
  for (let n = Math.ceil((from - zone) / small); n * small + zone <= to; n++) {
    const at = x(n * small + zone), big = n % 5 === 0;
    root.append(svg("line", { class: big ? "tick" : "rule", x1: at, x2: at, y1: bottom, y2: bottom + (big ? 7 : 4) }));
    const clear = cursor === null || Math.abs(at - cursorX) > (cursorWidth + space) / 2 - 12;
    if (big && clear && at > space / 3 && at < width - space / 3) {
      const t = n * small + zone;
      root.append(svg("text", { class: "axis", x: at, y: bottom + 22, "text-anchor": "middle" },
        step >= 86400000 ? day(t) : days ? `${day(t)} ${minute(t)}` : step < 60000 ? clock(t) : minute(t)));
    }
  }
  if (cursor !== null) root.append(svg("line", { class: "cursor", x1: cursor, x2: cursor, y1: 0, y2: bottom + 8 }));

  names.forEach((name, i) => {
    const y = middle(i), here = list.filter((a) => a.detector === name), lit = here.filter((a) => matches(a) && inLane(a));
    const others = here.filter((a) => !(matches(a) && inLane(a)));
    let labelEnd = -Infinity, before = -Infinity;
    for (const [groups, faded] of [[group(others, x), true], [group(lit, x), false]]) {
      for (const g of groups) {
        const start = x(g.start), end = x(g.end), isCurrent = g.members.some((a) => a.id === selected);
        const mark = svg("g", { class: `mark${isCurrent ? " selected" : ""}${faded ? " faded" : ""}` });
        if (end - start > 16) mark.append(svg("rect", { class: g.level, x: start, y: y - 2.5, width: end - start, height: 5, rx: 2 }));
        if (g.open) mark.append(svg("line", { class: "ongoing", x1: Math.max(end, start + 10), x2: width, y1: y, y2: y }));  // no end yet
        mark.append(shape(g.level, start, y));
        root.append(mark);
        if (faded) continue;
        const label = g.members.length > 1 ? `${num(g.members.length)} alerts` : own(KINDS, g.members[0].kind)?.[1] ?? "";
        const size = label.length * 7, flip = start + size + 10 > width, labelStart = flip ? start - size - 7 : start + 7;
        if (!stacked && (groups.length <= MAX_LABELS || isCurrent) && labelStart > labelEnd + 6) {
          mark.append(svg("text", { x: flip ? start - 7 : start + 7, y: y - 13, "text-anchor": flip ? "end" : "start" }, label));
          labelEnd = labelStart + size;
        }
        const reach = Math.min(12, (start - before) / 2);  // half way to the mark before it, so neither covers the other
        mark.append(svg("rect", { class: "hit", x: start - reach, y: y - 14, width: Math.max(12, end - start + 12) + reach, height: 28 }));
        before = start;
        mark.drawn = { group: g, x: start, y };
      }
    }
  });
  if (cursor !== null) {
    root.append(svg("rect", { class: "cursor-label", x: cursorX - cursorWidth / 2, y: bottom + 8, width: cursorWidth, height: 20, rx: 3 }),
      svg("text", { class: "axis cursor-text", x: cursorX, y: bottom + 22, "text-anchor": "middle" }, cursorText));
  }
}

function tooltip({ group: g, x, y }) {
  const [a] = g.members, box = $("tooltip"), chart = $("chart");
  box.replaceChildren(...(g.members.length > 1
    ? [el("strong", {}, `${num(g.members.length)} alerts close together`), el("span", {}, `${when(g.start)} to ${when(g.end)}`), el("span", {}, "Click for the newest")]
    : [el("strong", {}, title(a)), el("span", {}, address(a.source), " to ", address(a.target)),
      el("span", {}, `${words(severity(a))}, ${when(a.start)}${isOpen(a) ? ", still open" : ""}`)]));
  box.hidden = false;
  box.style.left = `${Math.min(chart.offsetLeft + x + 12, $("timeline").clientWidth - box.offsetWidth - 12)}px`;
  box.style.top = `${chart.offsetTop + y + 18}px`;
}

let mouse = null, over = null;  // where the mouse is on the chart, and the mark it is on

/** Also runs after every redraw, which replaces the marks, so a tooltip stays up instead of blinking. */
function hover() {
  const mark = mouse && document.elementFromPoint(mouse.clientX, mouse.clientY)?.closest(".mark");
  if (mark && mark !== over) tooltip(mark.drawn);
  if (!mark) $("tooltip").hidden = true;
  over = mark;
}

// --- list ---

function drawList(shown) {
  const listed = shown.slice(0, LIST_ROWS), keep = new Set(listed.map((a) => a.id)), body = document.querySelector("#alerts tbody");
  for (const [id, row] of rows) if (!keep.has(id)) { row.remove(); rows.delete(id); }
  // Rows are kept and moved as little as possible, so focus and the highlight survive an update.
  let next = body.firstElementChild;
  for (const a of listed) {
    let row = rows.get(a.id);
    if (!row) {
      row = el("tr", { "data-id": a.id });
      row.addEventListener("click", () => openAlert(a.id));
      rows.set(a.id, row);
    }
    if (row.alert !== a) {
      row.alert = a;
      row.replaceChildren(
        el("td", {}, el("span", { class: "severity" }, icon(severity(a)), el("span", { class: "word" }, words(severity(a))))),
        el("td", {}, el("span", { class: "name" }, title(a)), ...(isOpen(a) ? [el("span", { class: "open" }, "open")] : []),
          el("span", { class: "route" }, address(a.source), " to ", address(a.target))),
        el("td", {}, fitted(a.source)), el("td", {}, fitted(a.target)), el("td", { class: "mono" }, ...(today(a.start) || Number.isNaN(a.start) ? [] : [el("span", { class: "date" }, day(a.start)), " "]),
          Number.isNaN(a.start) ? "unknown" : clock(a.start)));
    }
    row.classList.toggle("new", fresh.has(a.id));
    row.tabIndex = a.id === selected ? 0 : -1;
    if (a.id === selected) row.setAttribute("aria-current", "true"); else row.removeAttribute("aria-current");
    if (row === next) next = next.nextElementSibling; else body.insertBefore(row, next);
  }
  $("more").hidden = shown.length <= LIST_ROWS;
  $("more").textContent = `These are the newest ${num(LIST_ROWS)} of ${num(shown.length)}. Use the filters to reach older ones.`;
}

// --- selected alert ---

/** The evidence field that was compared with the limit: [field, value], or [undefined, null]. */
function observed(a) {
  const name = Object.keys(OBSERVED).find((key) => typeof own(a.evidence ?? {}, key) === "number");
  return [name, name ? a.evidence[name] : null];
}

function sentence(a, n) {
  const many = (one, more = `${one}s`) => (n === null ? `many ${more}` : count(n, one, more));
  const probe = own({ vertical_fin: "FIN", vertical_null: "NULL", vertical_xmas: "Xmas" }, a.kind);
  const within = a.threshold?.window_seconds ? ` in ${num(a.threshold.window_seconds)} seconds` : "";
  if (a.kind === "vertical_syn") return [address(a.source), ` tried ${many("port")} on `, address(a.target)];
  if (probe) return [address(a.source), ` sent ${probe} packets to ${many("port")} on `, address(a.target)];
  if (a.kind === "horizontal") return [address(a.source), ` could not reach ${many("host")} on port `, mono(cut(String(a.target).replace("*:", "")))];
  if (a.kind === "mac_change") return ["The MAC address for ", address(a.target), n > 1 ? ` changed ${num(n)} times` : " changed"];
  if (a.kind === "pinned_mismatch") return [address(a.source), " claimed ", address(a.target), ", which is pinned to another MAC address"];
  if (a.kind === "source_flood") return [address(a.source), ` sent ${many("ping")}${within}`];
  if (a.kind === "target_flood") return [address(a.target), ` received ${many("ping")}${within}`];
  if (a.kind === "tunnel") return [address(a.source), " looked up ", el("span", { class: "whole" }, many("random-looking name")), " under ", address(a.target)];
  return [`${cut(title(a))}: `, address(a.source), " to ", address(a.target)];
}

/** A bar as long as the observed value, with the limit marked on it. */
function meter(heading, value, limit, level, note) {
  const at = (limit / value) * 100, anchor = at < 8 ? "start" : at > 92 ? "end" : "middle", times = value / limit;
  return el("div", {}, el("div", { class: "head" }, el("h3", {}, `${heading}: ${num(value)}`),
    el("p", {}, note ?? (times === 1 ? "Exactly the limit" : `${num(Number(times.toFixed(times < 10 ? 1 : 0)))} times the limit`))),
    svg("svg", { class: "meter", role: "img", "aria-label": `${num(value)} against a limit of ${num(limit)}` },
      svg("rect", { class: "within", x: 0, y: 4, width: `${at}%`, height: 10 }),
      svg("rect", { class: level, x: `${at}%`, y: 4, width: `${100 - at}%`, height: 10 }),
      svg("line", { class: "at", x1: `${at}%`, x2: `${at}%`, y1: 0, y2: 20 }),
      svg("text", { x: anchor === "middle" ? `${at}%` : anchor === "start" ? 0 : "100%", y: 35, "text-anchor": anchor }, `Limit ${num(limit)}`)));
}

// A limit of 1 means "any at all", and an address is not an amount. An old burst can also
// have raised the severity, leaving fewer changes now than the limit. None of these is a comparison.
const comparable = (value, limit) => typeof limit === "number" && limit > 1 && typeof value === "number" && value >= limit;

/** Draws what it can from the alert's own fields. Returns [node or null, the evidence fields it used]. */
function picture(a, n) {
  const e = a.evidence ?? {}, limit = a.threshold ?? {}, total = (sample) => Math.max(n ?? 0, sample.length);
  const head = (heading, note) => el("div", { class: "head" }, el("h3", {}, heading), el("p", {}, note));
  const sampled = (shown, sample) => (shown.length === total(sample) ? `All ${num(shown.length)}` : `A sample of ${shown.length} from ${num(total(sample))}`);

  const tiles = Array.isArray(e.sample_ports) ? "sample_ports" : Array.isArray(e.sample_hosts) ? "sample_hosts" : null;
  if (tiles) {
    const shown = e[tiles].slice(0, SAMPLES), left = total(e[tiles]) - shown.length;
    if (tiles === "sample_ports") shown.sort((p, q) => p - q);
    return [el("div", {}, head(tiles === "sample_ports" ? "Ports it tried" : "Hosts it could not reach", sampled(shown, e[tiles])),
      el("ul", { class: "tiles" }, ...shown.map((s) => el("li", { class: "mono" }, cut(s))), ...(left ? [el("li", { class: "left" }, `and ${num(left)} more`)] : []))), [tiles]];
  }
  if (typeof e.previous_mac === "string" && typeof e.new_mac === "string") {
    const old = e.previous_mac.split(":"), now = e.new_mac.split(":"), pinned = a.kind === "pinned_mismatch";
    if (old.length !== 6 || now.length !== 6) return [null, []];
    const parts = (mac, other) => mac.flatMap((part, i) => [...(i ? [el("i", {}, ":")] : []), el(part === other[i] ? "span" : "b", {}, cut(part))]);
    return [el("div", {}, head(pinned ? "The mismatch" : "The latest change", `${now.filter((part, i) => part !== old[i]).length} of 6 parts differ`),
      el("dl", { class: "macs" }, el("dt", {}, pinned ? "Pinned MAC" : "Old MAC"), el("dd", { class: "mono" }, ...parts(old, now)),
        el("dt", {}, pinned ? "Claimed MAC" : "New MAC"), el("dd", { class: "mono" }, ...parts(now, old)))), ["ip", "previous_mac", "new_mac"]];
  }
  if (typeof e.echo_requests_in_window === "number" && n > 0) {
    const each = Math.ceil(n / 1000), cells = Math.ceil(n / each), split = comparable(n, limit.value) ? Math.round(limit.value / each) : cells;
    const squares = (first, last) => Array.from({ length: last - first }, (_, k) => `M${((first + k) % 50) * 10} ${Math.floor((first + k) / 50) * 10}h8v8h-8z`).join("");
    return [el("div", {}, head("Pings in the window", limit.window_seconds ? `About ${num(Math.round(n / limit.window_seconds))} a second` : ""),
      svg("svg", { class: "pings", viewBox: `0 0 498 ${Math.ceil(cells / 50) * 10}`, role: "img", "aria-label": `${num(n)} pings, ${num(split === cells ? 0 : n - limit.value)} over the limit` },
        svg("path", { class: "within", d: squares(0, split) }), svg("path", { class: severity(a), d: squares(split, cells) })),
      el("p", { class: "note" }, `One square is ${each === 1 ? "one ping" : `${each} pings`}, 50 to a row.${split === cells ? "" : ` The grey ones are within the limit of ${num(limit.value)}.`}`)), []];
  }
  if (Array.isArray(e.sample_subdomains)) {
    const shown = e.sample_subdomains.slice(0, SAMPLES), bits = e.mean_entropy_bits, used = ["sample_subdomains"];
    const node = el("div", {}, head("Names it looked up", sampled(shown, e.sample_subdomains)),
      el("ul", { class: "names mono" }, ...shown.map((name) => el("li", {}, long(name)))));
    if (comparable(bits, limit.min_entropy_bits)) {
      node.append(meter("Randomness, in bits per character", bits, limit.min_entropy_bits, severity(a), "Both limits must be reached"));
      used.push("mean_entropy_bits");
    }
    return [node, used];
  }
  return [null, []];
}

function rule(limit, hasBar) {
  if (typeof limit.name !== "string") return "unknown";
  if (typeof limit.value !== "number") return `${limit.name}: ${limit.value}`;
  if (hasBar || limit.value <= 1) return limit.name;
  return `${limit.name}, limit ${num(limit.value)}${limit.window_seconds ? ` in ${num(limit.window_seconds)} seconds` : ""}`;
}

function drawDetail() {
  const a = alerts.get(selected), pane = $("detail"), reading = pane.contains(document.activeElement);
  if (!a || a === drawn) return;
  if (drawn?.id !== a.id) {
    for (const id of ["sentence", "ongoing", "limit", "explanation", "evidence", "facts"]) $(id).replaceChildren();
    pane.scrollTop = 0;
  }
  drawn = a;
  const limit = a.threshold ?? {}, [field, n] = observed(a), hasBar = comparable(n, limit.value), [node, used] = picture(a, n);
  patch($("sentence"), [icon(severity(a)), el("span")]);
  patch($("sentence").lastChild, [el("span", { class: "sr" }, `${words(severity(a))} severity: `), ...sentence(a, n)]);
  patch($("ongoing"), isOpen(a) ? [el("span", { class: "live" }, "Still open."), ` The numbers here are from when ${LAST_WRITTEN[a.status]}, and update when it closes.`] : []);
  patch($("limit"), hasBar
    ? [meter(`${OBSERVED[field]}${limit.window_seconds ? ` in ${num(limit.window_seconds)} seconds` : ""}`, n, limit.value, severity(a))] : []);
  drawExplanation(a.id);
  patch($("evidence"), node ? [node] : []);

  const name = own(TECHNIQUES, a.attack_id), fact = (label, value, style = "") => [el("dt", {}, cut(label)), el("dd", { class: style }, value)];
  const technique = name ? el("a", { href: `https://attack.mitre.org/techniques/${a.attack_id.replace(".", "/")}/`, target: "_blank", rel: "noreferrer" }, `${a.attack_id} ${name}`) : long(a.attack_id);
  const rest = Object.entries(a.evidence ?? {}).filter(([key]) => key !== field && !used.includes(key)).slice(0, 20);
  const font = (value) => (value === "multiple" ? "" : "mono");
  const lasted = !(a.start <= a.end) ? "" : isOpen(a) ? " so far" : ` (lasted ${duration(a.end - a.start)})`;
  patch($("facts"), [...fact("Alert", long(title(a))), ...fact("Severity", words(severity(a))),
    ...fact("Source", long(a.source), font(a.source)), ...fact("Target", long(a.target), font(a.target)),
    ...fact("First seen", mono(when(a.start))), ...fact("Last seen", el("span", {}, mono(when(a.end)), lasted)),
    ...fact("Status", long(words(a.status))), ...fact("Count", num(a.count)),
    ...fact("Rule", long(rule(limit, hasBar))), ...fact("Alert id", long(a.id), "mono"),
    ...rest.flatMap(([key, value]) => fact(words(key), long(typeof value === "object" ? JSON.stringify(value) : value), "wide")),
    ...fact("ATT&CK", technique, "wide")]);
  if (reading && !pane.contains(document.activeElement)) pane.focus({ preventScroll: true });
}

// --- Explain ---

function drawExplanation(id) {
  const box = $("explanation"), focused = box.contains(document.activeElement), state = explanations.get(id) ?? {}, { answer } = state;
  const label = state.waiting ? "Explaining" : state.error ? "Try again" : !answer ? "Explain" : state.open ? "Hide explanation" : "Show explanation";
  const note = state.waiting ? (paysClaude ? "Asking Claude about this alert. This may take a minute." : "Getting the explanation.")
    : state.error ? `No explanation: ${state.error}`
    : answer ? (answer.origin === "claude" ? "Written by Claude from this alert's fields. Check it before acting."
      : "Saved example for this kind of alert. It was not written about this one.")
    : paysClaude === null ? "" : paysClaude ? "This asks Claude, and is billed to your API account."
    : "No API key is set, so this shows a saved example for this kind of alert.";
  const press = button(label, () => {
    if (state.waiting) return;
    if (!answer) return explain(id);
    state.open = !state.open;
    drawExplanation(id);
    reveal();
  }, { class: answer ? "secondary" : "primary", ...(state.waiting ? { "aria-disabled": "true" } : {}), ...(answer ? { "aria-expanded": String(state.open) } : {}) });
  const parts = [el("div", { class: "ask" }, press, el("p", { class: state.error ? "failed" : "note" }, note))];
  if (state.waiting) parts.push(el("div", { class: "working" }, el("span")));
  if (answer && state.open) {
    const list = (items) => el("ul", {}, ...items.map((item) => el("li", {}, item)));
    parts.push(el("div", { class: "answer" },
      el("div", { class: "wide" }, el("h3", {}, "What this probably means"), el("p", {}, answer.what_happened)),
      el("div", { class: "wide" }, el("h3", {}, `Confidence: ${answer.confidence}`), el("p", {}, answer.confidence_reason)),
      el("div", {}, el("h3", {}, "Harmless explanations"), list(answer.harmless_explanations)),
      el("div", {}, el("h3", {}, "What to check next"), list(answer.next_checks))));
  }
  patch(box, parts);
  if (focused) box.querySelector("button").focus();
}

/** Only after a click. Moving through the list shows an open explanation at once. */
function reveal() {
  const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
  $("explanation").querySelector(".answer")?.animate(
    [{ opacity: 0, transform: still ? "none" : "translateY(-4px)" }, { opacity: 1, transform: "none" }],
    { duration: 180, easing: "cubic-bezier(.23, 1, .32, 1)" });
}

async function explain(id) {
  const show = (state) => {
    explanations.set(id, state);
    if (selected === id) drawExplanation(id);
  };
  show({ waiting: true });
  try {
    const reply = await fetch(`/api/alerts/${encodeURIComponent(id)}/explain`, { method: "POST", headers: { "X-NIDS": "1" } });
    const body = await reply.json().catch(() => ({ detail: `The dashboard server returned an error (${reply.status}).` }));
    show(reply.ok ? { answer: body, open: true } : { error: String(body.detail) });
    if (selected === id) reveal();
  } catch {
    show({ error: "Could not reach the dashboard server." });
  }
  $("announce").textContent = explanations.get(id).error ?? "Explanation ready";
}

async function readStatus() {
  try {
    ({ live_explanations: paysClaude, following } = await (await fetch("/api/status")).json());
    drawSoon();
    if (alerts.has(selected)) drawExplanation(selected);
  } catch { /* the stream reports a lost connection */ }
}

// --- the whole page ---

function drawEmpty(shown) {
  const nothing = shown.length === 0;
  $("list").hidden = $("detail").hidden = nothing;
  $("empty").hidden = !nothing;
  if (!nothing) return;
  $("empty").replaceChildren(...(!loaded ? [el("p", {}, "Loading alerts")]
    : alerts.size ? [el("h2", {}, "No alerts match"), el("p", {}, "Every alert is hidden by the search or the filters."), button("Clear filters", clearFilters, { class: "secondary" })]
    : [el("h2", {}, "No alerts yet"),
      el("p", {}, ...(following === null ? [] : ["Watching ", mono(plain(following)), ". "]), "New alerts appear here on their own. To raise one in the lab, run:"),
      el("pre", { class: "mono" }, "make lab-up\nmake attack SCENARIO=syn_scan")]));
}

// A new row pushes the others down, and a reader who is moving the mouse may be about to click one of them.
let moved = -REST_MS, resting = null;
const aiming = () => performance.now() - moved < REST_MS && !narrow(600) && $("alerts").matches(":hover");

function highlight(ids) {
  for (const id of ids) fresh.add(id);
  setTimeout(() => { for (const id of ids) { fresh.delete(id); rows.get(id)?.classList.remove("new"); } }, HIGHLIGHT_MS);
}

function release() {
  if (held.size) highlight([...held]);
  held.clear();
}

function draw() {
  const shown = [...alerts.values()].filter((a) => matches(a) && inLane(a)).sort(newestFirst);
  if (!aiming() || shown.every((a) => held.has(a.id))) release();
  const listed = shown.filter((a) => !held.has(a.id)), waiting = shown.length - listed.length;
  if (!listed.some((a) => a.id === selected)) picked = false;
  if (!picked) selected = listed[0]?.id ?? null;

  const bold = (list) => el("b", {}, num(list.length)), all = shown.length === alerts.size;
  $("totals").replaceChildren(...(loaded ? [bold(shown), ...(all ? [] : [` of ${num(alerts.size)}`]), alerts.size === 1 ? " alert, " : " alerts, ",
    bold(shown.filter((a) => severity(a) === "high")), " high, ", bold(shown.filter(isOpen)), " open"] : []));
  $("clear").hidden = !shown.length || !Object.values(filter).some(Boolean);
  $("held").hidden = !waiting;
  $("held").textContent = count(waiting, "new alert");
  clearTimeout(resting);
  if (waiting) resting = setTimeout(drawSoon, REST_MS);
  for (const choices of document.querySelectorAll(".choices")) {
    for (const choice of choices.children) choice.setAttribute("aria-pressed", String(choice.dataset.value === filter[choices.dataset.filter]));
  }
  drawEmpty(shown);
  drawTimeline();
  hover();
  drawList(listed);
  drawDetail();
}

let due = false;
function drawSoon() {  // several messages in one frame need one redraw
  if (due) return;
  due = true;
  requestAnimationFrame(() => { due = false; draw(); });
}

function pick(id) {
  selected = id;
  picked = true;
  draw();
}

/** What a click does. With the panes stacked, the alert is further down the page. */
function openAlert(id) {
  pick(id);
  if (narrow(900)) $("detail").scrollIntoView();
}

function receive(list) {
  const arrived = [];
  for (const a of list) {
    a.start = Date.parse(a.time);
    a.end = Date.parse(a.last_seen);
    if (loaded && !alerts.has(a.id)) arrived.push(a);
    alerts.set(a.id, a);
  }
  loaded = true;
  if (arrived.length) {
    // A hidden tab draws nothing, so its rows wait too, and are highlighted once the reader is back.
    if (aiming() || document.hidden) for (const a of arrived) held.add(a.id);
    else highlight(arrived.map((a) => a.id));
    if (document.hidden) document.title = `(${num(unseen += arrived.length)}) ${TITLE}`;
    $("announce").textContent = arrived.length > 1 ? `${arrived.length} new alerts` : `New alert: ${title(arrived[0])}, ${severity(arrived[0])} severity`;
  }
  drawSoon();
}

function connect() {
  const stream = new EventSource("/api/stream");
  stream.onopen = () => {
    $("connection").textContent = "Live";
    $("connection").className = "live";
    $("notice").hidden = true;
    readStatus();
  };
  stream.onmessage = (event) => receive(JSON.parse(event.data));
  stream.onerror = () => {
    if ($("notice").hidden) {
      $("connection").textContent = "Reconnecting";
      $("connection").className = "";
      $("notice").textContent = `Lost contact at ${clock(Date.now())}. Alerts may be out of date.`;
      $("notice").hidden = false;
    }
    if (stream.readyState === EventSource.CLOSED) setTimeout(connect, 3000);  // otherwise the browser retries
  };
}

for (const lane of document.querySelectorAll(".lane")) {
  lane.addEventListener("click", () => { filter.detector = filter.detector === lane.dataset.detector ? "" : lane.dataset.detector; draw(); });
}
for (const choices of document.querySelectorAll(".choices")) {
  choices.addEventListener("click", (e) => {
    const choice = e.target.closest("button");
    if (choice) { filter[choices.dataset.filter] = choice.dataset.value; draw(); }
  });
}
$("search").addEventListener("input", (e) => { filter.text = e.target.value.trim().toLowerCase(); draw(); });
$("clear").addEventListener("click", clearFilters);
$("chart").addEventListener("click", (e) => { const mark = e.target.closest(".mark"); if (mark) openAlert(mark.drawn.group.members.at(-1).id); });
$("chart").addEventListener("pointermove", (e) => { mouse = e.pointerType === "touch" ? null : e; hover(); });
$("chart").addEventListener("pointerleave", () => { mouse = null; hover(); });
$("alerts").addEventListener("pointermove", (e) => { if (e.pointerType !== "touch") moved = performance.now(); });
$("alerts").addEventListener("pointerleave", () => { if (held.size) drawSoon(); });
$("held").addEventListener("click", () => {
  release();
  draw();
  $("list").scrollTop = 0;
  rows.get(selected)?.focus({ preventScroll: true });
});
// Reading the selected alert counts as picking it, so a new one doesn't replace it.
for (const type of ["click", "wheel", "touchmove"]) $("detail").addEventListener(type, () => { picked = true; }, { passive: true });

function backToList() {
  const place = rows.get(selected) ?? $("list");  // an old alert has no row
  place.focus({ preventScroll: true });
  place.scrollIntoView({ block: narrow(900) ? "center" : "nearest" });
}

$("back").addEventListener("click", backToList);

document.addEventListener("keydown", (e) => {
  if (e.ctrlKey || e.metaKey || e.altKey) return;
  const pane = $("detail"), inside = pane.contains(e.target);
  if (e.key === "Escape" && inside) {
    backToList();
  } else if (e.key === "Escape") {
    filter.text = $("search").value = "";
    $("search").blur();
    draw();
  } else if (e.target === $("search")) {
    return;
  } else if (e.key === "/") {
    e.preventDefault();
    $("search").focus();
  } else if (e.key === "Enter" && alerts.has(selected) && (e.target === document.body || e.target.matches("#alerts tbody tr"))) {
    picked = true;
    pane.focus({ preventScroll: true });
    if (narrow(900)) pane.scrollIntoView();
  } else if ((e.key === "ArrowDown" || e.key === "ArrowUp") && inside && (narrow(900) || pane.scrollHeight > pane.clientHeight)) {
    return;  // the browser scrolls the alert being read
  } else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
    const order = [...document.querySelectorAll("#alerts tbody tr")], now = order.findIndex((row) => row.dataset.id === selected);
    const row = order[now < 0 ? 0 : now + (e.key === "ArrowDown" ? 1 : -1)];
    e.preventDefault();
    if (!row) return;
    pick(row.dataset.id);
    row.focus({ preventScroll: true });
    row.scrollIntoView({ block: "nearest" });
  }
});
document.addEventListener("visibilitychange", () => { unseen = 0; document.title = TITLE; });
window.addEventListener("resize", drawSoon);

let date = new Date().toDateString();
setInterval(() => {
  const ended = date !== (date = new Date().toDateString());
  if (ended) {  // times shown without a date were today's
    for (const row of rows.values()) row.alert = null;
    drawn = null;
  }
  if (ended || filter.minutes) draw();  // so "5 min" keeps meaning the last five minutes
}, 15000);
draw();
connect();
