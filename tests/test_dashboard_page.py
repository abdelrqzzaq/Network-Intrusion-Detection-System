"""What the dashboard page shows and how it behaves, checked in a real browser."""
import base64
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("anthropic")
from fastapi.testclient import TestClient  # noqa: E402
from test_dashboard import HOSTILE, INJECTION, alert, hostile_alert, running  # noqa: E402

from dashboard import explain  # noqa: E402
from dashboard.app import create_app  # noqa: E402

STATIC = Path(explain.__file__).with_name("static")
START = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)
LONG_NAME = "x" * 63 + "." + "<b>bold</b>" + "y" * 180 + ".exfil.test"
OLD_MAC, NEW_MAC = "02:00:00:00:00:01", "02:00:00:aa:00:02"


def at(seconds):
    return (START + timedelta(seconds=seconds)).isoformat(timespec="microseconds")


def make(number, detector, kind, evidence, threshold, seconds=None, **changes):
    seconds = number * 10 if seconds is None else seconds
    usual = {"status": "closed", "severity": "medium", "source": "172.30.0.66", "target": "172.30.0.20"}
    return alert(id=f"{number:012x}", detector=detector, kind=kind, evidence=evidence, threshold=threshold,
                 time=at(seconds), last_seen=at(seconds + 5), **(usual | changes))


def scan(number=1, ports=100, limit=25, kind="vertical_syn", **changes):
    return make(number, "scan", kind, {"distinct_ports_in_window": ports, "sample_ports": [443, 22, 80]},
                {"name": "scan.vertical_ports", "value": limit, "window_seconds": 60}, attack_id="T1046", **changes)


def arp(number=2, changes=1, value=1, kind="mac_change", name="any MAC change", **more):
    return make(number, "arp", kind, {"ip": "172.30.0.10", "previous_mac": OLD_MAC, "new_mac": NEW_MAC,
                                      "changes_in_window": changes}, {"name": name, "value": value},
                source=NEW_MAC, target="172.30.0.10", attack_id="T1557.002", **more)


def flood(number=3, pings=217, **more):
    return make(number, "icmp", "target_flood", {"echo_requests_in_window": pings},
                {"name": "icmp.per_target", "value": 80, "window_seconds": 10}, source="multiple", attack_id="T1498.001", **more)


def tunnel(number=4, **changes):
    return make(number, "dns", "tunnel", {"unique_subdomains_in_window": 400, "mean_entropy_bits": 3.86,
                                          "sample_subdomains": ["13c0e8f0.t", "c158f3e7.t"]},
                {"name": "dns.unique_subdomains", "value": 60, "window_seconds": 60, "min_entropy_bits": 3.0},
                **({"severity": "high", "target": "exfil.test"} | changes))


ONE_OF_EACH = [scan(), arp(), flood(), tunnel()]


# --- files and headers ---

def test_only_self_hosted_fonts_were_added_to_the_policy(tmp_path):
    app = create_app(tmp_path, explain.Explainer(cache=tmp_path / "c.json", live=False))
    reply = TestClient(app, base_url="http://127.0.0.1").get("/")
    assert reply.headers["content-security-policy"] == (
        "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; "
        "img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
    assert reply.headers["x-content-type-options"] == "nosniff"


def test_fonts_are_in_the_repo_with_their_licence():
    fonts = re.findall(r"url\(([^)]+)\)", (STATIC / "style.css").read_text(encoding="utf-8"))
    assert len(fonts) == 4
    for font in fonts:
        assert (STATIC / font).read_bytes()[:4] == b"wOF2"
    assert "SIL OPEN FONT LICENSE" in (STATIC / "fonts/LICENSE.txt").read_text(encoding="utf-8")


def test_page_has_no_inline_code_and_loads_nothing_from_outside():
    page = (STATIC / "index.html").read_text(encoding="utf-8")
    assert not re.search(r"\sstyle=|<style|\son\w+=|<script(?![^>]*src=)", page)
    everything = page + "".join((STATIC / name).read_text(encoding="utf-8") for name in ("style.css", "app.js"))
    assert set(re.findall(r"https?://([^/\"'`]+)", everything)) == {"www.w3.org", "attack.mitre.org"}


def test_no_decoration_the_design_rules_out():
    style = (STATIC / "style.css").read_text(encoding="utf-8")
    assert not re.search(r"gradient|box-shadow|text-shadow|backdrop-filter|blur\(|uppercase", style)


def test_hover_styles_are_only_for_pointers_that_can_hover():
    """On a touch screen a hover style stays on after the tap."""
    before, inside = (STATIC / "style.css").read_text(encoding="utf-8").split("@media (hover: hover) and (pointer: fine) {")
    block = inside[:inside.index("\n}")]
    assert ":hover" in block and ":hover" not in before + inside[len(block):]


# --- in a browser ---

@pytest.fixture(scope="module")
def browser():
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        chrome = p.chromium.launch(channel="chrome")
        yield chrome
        chrome.close()


@pytest.fixture
def dashboard(browser, tmp_path):
    """dashboard(alerts) opens the page. `page.add(alert)` writes one more to the file it follows."""
    cleanup = []

    def open_page(alerts, explainer=None, width=1440, height=900, now=None, **options):
        path = tmp_path / "alerts.jsonl"
        path.write_text("".join(json.dumps(a) + "\n" for a in alerts), encoding="utf-8")
        server = running(create_app(tmp_path, explainer or explain.Explainer(cache=tmp_path / "c.json", live=False)))
        url = server.__enter__()
        page = browser.new_page(viewport={"width": width, "height": height}, **options)
        page.set_default_timeout(8000)
        page.problems = []
        page.on("pageerror", lambda e: page.problems.append(str(e)))
        page.on("dialog", lambda d: (page.problems.append(d.message), d.dismiss()))
        page.on("console", lambda m: page.problems.append(m.text) if m.type == "error" else None)
        if now:
            page.clock.install(time=now)
        page.goto(url)
        page.locator("#connection.live").wait_for()

        def add(new):
            with open(path, "a", encoding="utf-8") as f:
                f.write(json.dumps(new) + "\n")
        page.add = add
        cleanup.append((page, server))
        if alerts:
            page.locator("#alerts tbody tr").first.wait_for()
        return page

    yield open_page
    for page, server in cleanup:
        page.close()
        server.server.force_exit = True
        server.__exit__()


def text(page, selector):
    return re.sub(r"\s+", " ", page.locator(selector).inner_text())


def contrast_on_screen(browser, page, label):
    """Between the lightest and darkest pixel where the text is, because styles alone don't show what is drawn."""
    area = label.evaluate("""e => { const range = document.createRange(); range.selectNodeContents(e);
        const r = range.getBoundingClientRect(); return { x: r.x + 1, y: r.y + 1, width: r.width - 2, height: r.height - 2 }; }""")
    picture, blank = base64.b64encode(page.screenshot(clip=area)).decode(), browser.new_page()
    try:
        return blank.evaluate("""async picture => {
            const image = await createImageBitmap(new Blob([Uint8Array.from(atob(picture), c => c.charCodeAt(0))]));
            const canvas = new OffscreenCanvas(image.width, image.height).getContext("2d");
            canvas.drawImage(image, 0, 0);
            const { data } = canvas.getImageData(0, 0, image.width, image.height), light = [];
            for (let i = 0; i < data.length; i += 4) {
                const [r, g, b] = [...data.slice(i, i + 3)].map(v => v / 255).map(v => v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4);
                light.push(0.2126 * r + 0.7152 * g + 0.0722 * b);
            }
            return (Math.max(...light) + 0.05) / (Math.min(...light) + 0.05); }""", picture)
    finally:
        blank.close()


def rows(page):
    return page.locator("#alerts tbody tr")


def selected(page):
    return page.locator('#alerts tr[aria-current="true"]').get_attribute("data-id")


def current(page, number):
    page.locator(f'#alerts tr[aria-current="true"][data-id="{number:012x}"]').wait_for()


@pytest.mark.browser
@pytest.mark.parametrize("given, expected", [
    (scan(), "172.30.0.66 tried 100 ports on 172.30.0.20"),
    (scan(kind="vertical_fin"), "172.30.0.66 sent FIN packets to 100 ports on 172.30.0.20"),
    (scan(kind="vertical_xmas"), "172.30.0.66 sent Xmas packets to 100 ports on 172.30.0.20"),
    (make(1, "scan", "horizontal", {"failed_hosts_in_window": 15, "sample_hosts": ["10.0.0.1"]},
          {"name": "scan.horizontal_hosts", "value": 15, "window_seconds": 60}, target="*:445"),
     "172.30.0.66 could not reach 15 hosts on port 445"),
    (arp(), "The MAC address for 172.30.0.10 changed"),
    (arp(changes=2), "The MAC address for 172.30.0.10 changed 2 times"),
    (arp(kind="pinned_mismatch", name="arp.pinned", value=OLD_MAC), f"{NEW_MAC} claimed 172.30.0.10, which is pinned to another MAC address"),
    (flood(), "172.30.0.20 received 217 pings in 10 seconds"),
    (tunnel(), "172.30.0.66 looked up 400 random-looking names under exfil.test"),
    (alert(kind="new_kind", detector="new", evidence={}, threshold={}), "New kind: 172.30.0.66 to exfil.test"),
])
def test_one_plain_sentence_for_each_kind(dashboard, given, expected):
    page = dashboard([given])
    assert text(page, "#sentence").endswith(expected)
    assert page.problems == []


@pytest.mark.browser
@pytest.mark.parametrize("given, expected", [
    (scan(), "100 against a limit of 25"),
    (scan(ports=25), "25 against a limit of 25"),
    (arp(changes=3, value=3, name="arp.flips_for_high"), "3 against a limit of 3"),
    (arp(), None),                                                       # any change at all fires
    (arp(changes=2, value=3, name="arp.flips_for_high"), None),          # an old burst raised it; 2 of 3 would mislead
    (arp(kind="pinned_mismatch", name="arp.pinned", value=OLD_MAC), None),  # the limit is an address
    (alert(evidence={}, threshold={}), None),
])
def test_bar_appears_only_for_a_real_comparison(dashboard, given, expected):
    page = dashboard([given])
    bars = page.locator("#limit [role=img]")
    assert bars.count() == (1 if expected else 0)
    if expected:
        assert bars.get_attribute("aria-label") == expected
    assert page.problems == []


@pytest.mark.browser
def test_evidence_pictures(dashboard):
    page = dashboard(ONE_OF_EACH)
    assert "13c0e8f0.t" in text(page, "#evidence")
    assert page.locator("#evidence [role=img]").get_attribute("aria-label") == "3.86 against a limit of 3"

    rows(page).nth(1).click()  # ping flood
    assert page.locator("#evidence [role=img]").get_attribute("aria-label") == "217 pings, 137 over the limit"
    assert page.locator("#evidence path").evaluate_all("paths => paths.map(p => p.getAttribute('d').split('M').length - 1)") == [80, 137]

    rows(page).nth(2).click()  # ARP: only the parts that differ are marked
    assert page.locator("#evidence b").all_inner_texts() == ["00", "01", "aa", "02"]

    rows(page).nth(3).click()  # scan
    assert page.locator("#evidence li").all_inner_texts() == ["22", "80", "443", "and 97 more"]
    assert page.problems == []


@pytest.mark.browser
def test_technique_link(dashboard):
    page = dashboard([arp()])
    link = page.get_by_role("link", name="T1557.002 ARP Cache Poisoning")
    assert link.get_attribute("href") == "https://attack.mitre.org/techniques/T1557/002/"


@pytest.mark.browser
def test_newest_alert_is_selected_until_the_reader_picks_one(dashboard):
    page = dashboard([scan(1), scan(2)])
    assert selected(page) == f"{2:012x}"
    page.add(scan(3))
    current(page, 3)  # nobody has picked yet, so it follows
    rows(page).nth(2).click()
    page.mouse.move(700, 20)
    page.add(scan(4))
    page.locator(f'#alerts tr[data-id="{4:012x}"]').wait_for()
    assert selected(page) == f"{1:012x}"  # a new alert never takes the page away from the reader


@pytest.mark.browser
def test_rows_stay_put_while_the_mouse_is_on_the_list(dashboard):
    """A row that arrives pushes the others down, just as the reader is about to click one of them."""
    page = dashboard([scan(1), scan(2), scan(3)])
    rows(page).nth(1).hover()
    page.add(tunnel(4))
    page.get_by_role("button", name="1 new alert").wait_for()
    assert rows(page).count() == 3 and text(page, "#totals").startswith("4 alerts")  # the rest of the page shows it at once
    page.mouse.down()
    page.mouse.up()
    assert selected(page) == f"{2:012x}"  # the row that was under the mouse all along
    page.mouse.move(700, 20)
    page.locator(f'tr.new[data-id="{4:012x}"]').wait_for()
    assert selected(page) == f"{2:012x}" and not page.locator("#held").is_visible()

    rows(page).nth(1).hover()
    page.add(scan(5))
    page.add(scan(6))
    page.get_by_role("button", name="2 new alerts").click()
    assert rows(page).count() == 6 and page.locator("tr.new").count() >= 2
    assert page.problems == []


@pytest.mark.browser
def test_a_mouse_at_rest_does_not_hold_rows_back(dashboard):
    """Someone watching the page may leave the mouse anywhere, and must still see alerts arrive."""
    page = dashboard([scan(1), scan(2)])
    rows(page).nth(1).hover()
    page.add(tunnel(3))
    page.get_by_role("button", name="1 new alert").wait_for()
    page.locator(f'tr.new[data-id="{3:012x}"]').wait_for()  # without another move
    assert selected(page) == f"{3:012x}"


@pytest.mark.browser
def test_alerts_that_arrive_in_a_background_tab_are_highlighted_on_return(dashboard):
    page = dashboard([scan(1)])
    page.evaluate("""() => { Object.defineProperty(document, "hidden", { value: true, configurable: true });
        window.frames_due = []; window.requestAnimationFrame = f => frames_due.push(f); }""")  # browsers draw nothing in a hidden tab
    page.add(scan(2))
    page.wait_for_timeout(3500)  # longer than the highlight lasts
    page.evaluate("""() => { Object.defineProperty(document, "hidden", { value: false, configurable: true });
        document.dispatchEvent(new Event("visibilitychange")); frames_due.forEach(f => f()); }""")
    assert page.locator(f'tr.new[data-id="{2:012x}"]').count() == 1


@pytest.mark.browser
def test_alerts_get_their_date_when_the_day_ends(dashboard):
    """A page left open overnight must not make yesterday's alerts look like today's."""
    late = datetime(2026, 12, 22, 23, 58, tzinfo=timezone.utc)
    page = dashboard([scan(1, seconds=(late - START).total_seconds())], timezone_id="UTC", now=late + timedelta(minutes=1))
    assert page.locator("#alerts .date").count() == 0 and "Dec 22" not in text(page, "#facts")
    page.clock.run_for(120_000)
    assert text(page, "#alerts .date") == "Dec 22" and "Dec 22 23:58:00" in text(page, "#facts")


@pytest.mark.browser
def test_only_a_new_alert_is_highlighted_and_only_once(dashboard):
    page = dashboard([scan(1)])
    assert page.locator("tr.new").count() == 0
    page.add(scan(2))
    row = page.locator(f'tr.new[data-id="{2:012x}"]')
    row.wait_for()
    assert row.locator("td").first.evaluate("cell => getComputedStyle(cell).animationName") == "arrive"
    page.locator("tr.new").wait_for(state="detached", timeout=5000)
    page.add(scan(2, status="open", ports=200))  # an update is not a new alert
    page.wait_for_timeout(800)
    assert page.locator("tr.new").count() == 0


@pytest.mark.browser
def test_reduced_motion_marks_a_new_alert_without_moving(dashboard):
    page = dashboard([scan(1)], reduced_motion="reduce")
    page.add(scan(2))
    cell = page.locator("tr.new td").first
    cell.wait_for()
    assert cell.evaluate("cell => getComputedStyle(cell).animationName") == "none"
    page.locator("tr.new").wait_for(state="detached", timeout=5000)


@pytest.mark.browser
def test_filters(dashboard):
    page = dashboard(ONE_OF_EACH)
    lane = page.get_by_role("button", name="Port scan")
    lane.click()
    assert lane.get_attribute("aria-pressed") == "true"
    assert rows(page).count() == 1 and selected(page) == f"{1:012x}"
    assert text(page, "#totals") == "1 of 4 alerts, 0 high, 0 open"
    lane.click()  # again to clear it
    assert rows(page).count() == 4
    page.get_by_role("button", name="High", exact=True).click()
    assert rows(page).count() == 1
    page.get_by_role("button", name="5 min").click()  # the alerts have fixed times in the past or future
    page.get_by_role("button", name="All severities").click()
    page.get_by_role("button", name="Any time").click()
    assert rows(page).count() == 4
    assert page.locator("select").count() == 0


@pytest.mark.browser
def test_keyboard(dashboard):
    page = dashboard(ONE_OF_EACH)
    page.keyboard.press("ArrowDown")
    assert selected(page) == f"{3:012x}"
    page.keyboard.press("ArrowDown")
    page.keyboard.press("ArrowUp")
    page.keyboard.press("ArrowUp")
    page.keyboard.press("ArrowUp")  # already at the top
    assert selected(page) == f"{4:012x}"
    page.keyboard.press("/")
    assert page.evaluate("document.activeElement.id") == "search"
    page.keyboard.type("EXFIL/")
    assert page.locator("#search").input_value() == "EXFIL/"
    page.locator("#search").fill("exfil")
    assert rows(page).count() == 1
    page.keyboard.press("Escape")
    assert page.locator("#search").input_value() == "" and rows(page).count() == 4


@pytest.mark.browser
def test_keyboard_goes_into_an_alert_and_back(dashboard):
    page = dashboard(ONE_OF_EACH, height=620)
    page.keyboard.press("Enter")
    assert page.evaluate("document.activeElement.id") == "detail"
    page.keyboard.press("ArrowDown")  # now it scrolls what is being read
    page.wait_for_timeout(300)
    assert page.evaluate("document.querySelector('#detail').scrollTop") > 0
    assert selected(page) == f"{4:012x}"
    page.keyboard.press("Escape")
    assert page.evaluate("document.activeElement.dataset.id") == f"{4:012x}"
    page.keyboard.press("ArrowDown")
    assert selected(page) == f"{3:012x}"


@pytest.mark.browser
def test_an_update_does_not_lose_the_readers_place(dashboard):
    name, still_open = "q" * 300 + ".t", tunnel(1, status="open")
    still_open["evidence"]["sample_subdomains"] = [name]
    page = dashboard([still_open])
    page.get_by_role("button", name="Show all").click()
    page.get_by_role("link", name="T1071.004").focus()
    page.locator("#sentence .mono").first.evaluate("e => getSelection().selectAllChildren(e)")
    page.add(still_open | {"status": "closed", "count": 4321, "evidence": still_open["evidence"] | {"unique_subdomains_in_window": 500}})
    page.locator("#facts").get_by_text("4,321").wait_for()
    assert "looked up 500 " in text(page, "#sentence")
    assert page.evaluate("document.activeElement.textContent").startswith("T1071.004")
    assert page.evaluate("getSelection().toString()") == "172.30.0.66"
    assert name in page.locator("#evidence").inner_text()
    assert page.problems == []


@pytest.mark.browser
def test_an_open_alert_says_its_numbers_are_not_final(dashboard):
    """The sensor writes an alert when it is raised, when it gets worse and when it closes, and nothing in between."""
    page = dashboard([arp(status="open")])
    assert "Still open. The numbers here are from when it was raised" in text(page, "#detail")
    page.add(arp(status="escalated", severity="high", changes=3, value=3, name="arp.flips_for_high"))
    page.get_by_text("from when it became high severity").wait_for()
    page.add(arp(status="closed", severity="high", changes=3, value=3, name="arp.flips_for_high"))
    page.get_by_text("Still open").wait_for(state="detached")
    assert "(lasted 5 seconds)" in text(page, "#facts")


@pytest.mark.browser
def test_missing_values_are_called_unknown(dashboard):
    nothing = dict.fromkeys(scan(), None) | {"id": "all-empty"}
    page = dashboard([{"id": "only-an-id"}, nothing])
    for index in range(2):
        rows(page).nth(index).click()
        assert "unknown" in text(page, "#facts")
        assert not re.search(r"undefined|null|NaN|\[object", page.locator("main").inner_text(), re.I)
    assert text(page, "#totals") == "2 alerts, 0 high, 0 open"
    assert page.problems == []


@pytest.mark.browser
def test_characters_that_hide_or_reorder_text_are_spelled_out(dashboard):
    """A right-to-left mark can make one domain look like another."""
    page = dashboard([tunnel(target="ab\u202etset.lifxe\u202c\x1b[31m\x00.test", source="10.0.0.1\u200b")])
    assert "ab\\u202etset.lifxe\\u202c\\x1b[31m\\x00.test" in text(page, "#sentence")
    assert "10.0.0.1\\u200b" in text(page, "#facts")
    assert page.evaluate("/[\\u0000-\\u0009\\u001b\\u200b\\u202a-\\u202e]/.test(document.querySelector('main').textContent)") is False


@pytest.mark.browser
def test_clearing_every_filter_at_once(dashboard):
    page = dashboard(ONE_OF_EACH)
    clear = page.get_by_role("button", name="Clear filters")
    assert not clear.is_visible()
    page.get_by_role("button", name="Medium", exact=True).locator("svg").click()  # the shape is part of the button
    page.get_by_role("button", name="Port scan").click()
    page.locator("#search").fill("172")
    assert rows(page).count() == 1
    clear.click()
    assert rows(page).count() == 4 and page.locator("#search").input_value() == "" and not clear.is_visible()


@pytest.mark.browser
@pytest.mark.parametrize("width", [1440, 960, 650, 390])
def test_filtering_does_not_move_the_chart(dashboard, width):
    """The button that clears the filters appears where there is already room for it."""
    page = dashboard(ONE_OF_EACH, width=width)
    page.evaluate("document.fonts.ready.then(() => true)")
    place = page.locator("#chart").bounding_box()["y"]
    page.get_by_role("button", name="Port scan").click()
    assert page.get_by_role("button", name="Clear filters").is_visible()
    assert page.locator("#chart").bounding_box()["y"] == place


@pytest.mark.browser
def test_empty_page_says_what_it_follows_and_how_to_raise_an_alert(dashboard, tmp_path):
    page = dashboard([])
    page.get_by_text(f"Watching {tmp_path}").wait_for()
    assert "make lab-up make attack SCENARIO=syn_scan" in text(page, "#empty")


@pytest.mark.browser
def test_empty_states(dashboard):
    page = dashboard([])
    page.get_by_text("No alerts yet").wait_for()
    assert not page.locator("#list").is_visible() and not page.locator("#detail").is_visible()
    page.add(scan())
    current(page, 1)
    assert not page.get_by_text("No alerts yet").is_visible()
    page.locator("#search").fill("nothing like this")
    page.get_by_text("No alerts match").wait_for()
    page.get_by_role("button", name="Clear filters").click()
    assert rows(page).count() == 1 and page.locator("#search").input_value() == ""


@pytest.mark.browser
def test_reconnecting_keeps_the_alerts_and_recovers(browser, tmp_path):
    """Kills the real server process, because only that closes its connections the way a crash does."""
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        port = str(free.getsockname()[1])
    (tmp_path / "alerts.jsonl").write_text(json.dumps(scan()) + "\n", encoding="utf-8")
    clean = {name: value for name, value in os.environ.items() if name not in explain.CREDENTIALS}

    def start():
        server = subprocess.Popen([sys.executable, "-m", "dashboard", "--alerts", str(tmp_path), "--port", port],
                                  cwd=tmp_path, env=clean | {"PYTHONPATH": str(STATIC.parent.parent)}, stdout=subprocess.DEVNULL)
        for _ in range(200):
            with socket.socket() as probe:
                if probe.connect_ex(("127.0.0.1", int(port))) == 0:
                    return server
            time.sleep(0.05)
        raise RuntimeError("the dashboard did not start")

    server = start()
    page = browser.new_page()
    try:
        page.goto(f"http://127.0.0.1:{port}")
        rows(page).first.wait_for()
        page.evaluate("document.fonts.ready.then(() => true)")
        place = rows(page).first.bounding_box()
        server.kill()
        page.locator("#notice").wait_for()
        assert text(page, "#connection") == "Reconnecting" and "out of date" in text(page, "#notice")
        assert rows(page).first.bounding_box() == place  # the warning doesn't push the list away from the mouse
        assert rows(page).count() == 1 and text(page, "#sentence").endswith("tried 100 ports on 172.30.0.20")
        server.wait()
        server = start()
        page.locator("#connection.live").wait_for()
        page.wait_for_timeout(300)
        assert not page.locator("#notice").is_visible()
        assert rows(page).count() == 1 and page.locator("tr.new").count() == 0  # it already had this alert
    finally:
        page.close()
        server.kill()


class SlowClaude:
    live = True

    def __init__(self, answer):
        self.answer, self.ready = answer, threading.Event()

    def explain(self, alert):
        self.ready.wait(10)
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


ANSWER = {"what_happened": f"The name says {INJECTION} <img src=x>", "confidence": "low", "confidence_reason": "Little evidence.",
          "harmless_explanations": ["A test"], "next_checks": ["Look again"]}


@pytest.mark.browser
def test_explaining_then_an_answer_from_claude(dashboard):
    claude = SlowClaude(ANSWER | {"origin": "claude"})
    page = dashboard([tunnel()], explainer=claude)
    page.get_by_text("billed").wait_for()
    page.get_by_role("button", name="Explain").click()
    page.get_by_role("button", name="Explaining").wait_for()
    claude.ready.set()
    page.get_by_text("Written by Claude from this alert's fields. Check it before acting.").wait_for()
    assert "<img src=x>" in text(page, "#explanation") and page.locator("img").count() == 0
    assert page.evaluate("document.activeElement.textContent") == "Hide explanation"  # focus stays on the button
    page.keyboard.press("Enter")
    assert "Little evidence." not in text(page, "#explanation")
    page.get_by_role("button", name="Show explanation").click()
    assert "Little evidence." in text(page, "#explanation")
    assert page.problems == []


@pytest.mark.browser
def test_explain_is_always_about_the_alert_on_screen(dashboard):
    """The button looks the same for every alert, so it must not keep the one it was first drawn for."""
    class Recorder:
        live, asked = False, []

        def explain(self, alert):
            self.asked.append(alert["id"])
            return ANSWER | {"origin": "example"}
    page = dashboard([scan(1)], explainer=Recorder())
    page.add(tunnel(2))
    current(page, 2)
    page.get_by_role("button", name="Explain").click()
    page.get_by_role("button", name="Hide explanation").wait_for()
    rows(page).nth(1).click()
    page.get_by_role("button", name="Explain").click()
    page.get_by_role("button", name="Hide explanation").wait_for()
    assert Recorder.asked == [f"{2:012x}", f"{1:012x}"]


@pytest.mark.browser
def test_show_all_never_reveals_an_earlier_text(dashboard):
    """Two names can share a beginning and a length, and an attacker picks both."""
    old, new = "q" * 200 + "old.exfil.test", "q" * 200 + "new.exfil.test"
    first = tunnel(1, status="open", target=old)
    page = dashboard([first, scan(2, target=new, seconds=0)])
    page.add(first | {"status": "closed", "target": new})
    page.get_by_text("Still open").wait_for(state="detached")
    page.locator("#facts").get_by_role("button", name="Show all").click()
    assert new in page.locator("#facts").inner_text() and old not in page.locator("#facts").inner_text()


@pytest.mark.browser
def test_explain_error_can_be_retried(dashboard):
    claude = SlowClaude(explain.ExplainError("Could not reach the API."))
    claude.ready.set()
    page = dashboard([tunnel()], explainer=claude)
    page.get_by_role("button", name="Explain").click()
    page.locator("#explanation").get_by_text("Could not reach the API.").wait_for()
    claude.answer = ANSWER | {"origin": "claude"}
    page.get_by_role("button", name="Try again").click()
    page.get_by_text("Written by Claude").wait_for()


@pytest.mark.browser
def test_saved_example_says_so(dashboard):
    page = dashboard([tunnel()])
    page.get_by_role("button", name="Explain").click()
    page.get_by_text("Saved example for this kind of alert. It was not written about this one.").wait_for()


@pytest.mark.browser
@pytest.mark.parametrize("scheme", ["dark", "light"])
@pytest.mark.parametrize("width", [1440, 390])
def test_hostile_and_very_long_names_do_not_break_the_page(dashboard, width, scheme):
    real = tunnel(5, target=LONG_NAME)
    real["evidence"]["sample_subdomains"] = [LONG_NAME] * 3
    worst = hostile_alert() | {"time": at(0), "last_seen": at(1), "source": HOSTILE}
    page = dashboard([real, worst, *ONE_OF_EACH], width=width, color_scheme=scheme)
    for index in range(rows(page).count()):
        rows(page).nth(index).click()
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        assert page.locator("#detail").evaluate("pane => pane.scrollWidth <= pane.clientWidth")
    page.get_by_role("button", name=re.compile("Show all")).first.click()
    assert "a" * 5000 in page.locator("#detail").inner_text().replace("\n", "")
    assert page.locator("#detail img, #alerts img, #detail b").count() == 0
    assert page.problems == []


@pytest.mark.browser
def test_five_hundred_alerts(dashboard):
    many = [(tunnel if i % 50 == 0 else scan)(i, seconds=i * 3) for i in range(1, 501)]
    page = dashboard(many)
    assert rows(page).count() == 500 and text(page, "#totals").startswith("500 alerts, 10 high")
    assert page.locator("#chart .mark").count() < 250  # marks that would overlap are drawn as one
    assert page.locator("#chart .mark text").count() < 15
    assert page.locator("#list").evaluate("pane => pane.scrollHeight > pane.clientHeight")
    for _ in range(30):
        page.keyboard.press("ArrowDown")
    assert selected(page) == f"{470:012x}"
    assert page.locator('#alerts tr[aria-current="true"]').evaluate(
        "row => { const r = row.getBoundingClientRect(), p = document.querySelector('#list').getBoundingClientRect();"
        " return r.top >= p.top && r.bottom <= p.bottom + 1; }")
    assert page.problems == []


@pytest.mark.browser
@pytest.mark.parametrize("days_ago", [0, 3])  # older alerts show a date as well
@pytest.mark.parametrize("width", [1440, 1280, 390])
def test_nothing_in_the_list_is_cut_short(dashboard, width, days_ago):
    start = (datetime.now(timezone.utc) - START).total_seconds() - days_ago * 86400
    page = dashboard([kind(seconds=start - i) for i, kind in enumerate((scan, arp, flood, tunnel))], width=width)
    assert page.locator("#alerts .date").count() == (4 if days_ago else 0)
    cut = page.locator("#alerts td, #alerts th, #alerts .route").evaluate_all(
        "cells => cells.filter(c => c.offsetParent && c.scrollWidth > c.clientWidth).map(c => c.textContent)")
    assert cut == []


@pytest.mark.browser
def test_open_alerts_are_marked_on_the_timeline(dashboard):
    page = dashboard([scan(1), arp(2, status="open")])
    assert page.locator("#chart .mark").count() == 2 and page.locator("#chart .mark .ongoing").count() == 1
    page.locator("#chart .mark .hit").nth(1).hover()
    assert "still open" in text(page, "#tooltip")


@pytest.mark.browser
def test_pointing_at_a_mark_never_picks_its_neighbour(dashboard):
    page = dashboard([scan(i, seconds=i * 3) for i in range(1, 301)])
    wrong = page.locator("#chart .mark").evaluate_all("""marks => marks.filter(mark => {
        const r = mark.querySelector(".shape").getBoundingClientRect(), y = r.y + r.height / 2;
        return [r.left + 2, r.right - 2].some(x => document.elementFromPoint(x, y).closest(".mark") !== mark); }).length""")
    assert page.locator("#chart .mark").count() > 50 and wrong == 0


@pytest.mark.browser
def test_tooltip_does_not_blink_while_alerts_arrive(dashboard):
    page = dashboard([scan(1), flood(2)])
    page.locator("#chart .hit").first.hover()
    assert text(page, "#tooltip").startswith("SYN port scan 172.30.0.66 to 172.30.0.20")
    page.evaluate("""() => { window.blinks = 0; const box = document.querySelector("#tooltip");
        new MutationObserver(() => { blinks += box.hidden; }).observe(box, { attributes: true, attributeFilter: ["hidden"] }); }""")
    for number in (3, 4):  # within the times already shown, so the mark under the mouse stays there
        page.add(arp(number, seconds=10 + number))
        page.locator(f'#alerts tr[data-id="{number:012x}"]').wait_for()
    assert page.evaluate("blinks") == 0 and page.locator("#tooltip").is_visible()
    page.mouse.move(700, 880)
    assert not page.locator("#tooltip").is_visible()


@pytest.mark.browser
def test_narrow_page_goes_to_the_alert_and_back(dashboard):
    page = dashboard(ONE_OF_EACH, width=390, height=700, has_touch=True, is_mobile=True)
    in_view = "e => { const r = e.getBoundingClientRect(); return r.top >= 0 && r.bottom <= innerHeight; }"
    page.locator("#chart .hit").first.tap()
    page.wait_for_timeout(200)
    assert selected(page) == f"{1:012x}" and page.locator("#sentence").evaluate(in_view)
    page.keyboard.press("Enter")
    page.locator("#detail").focus()
    before = page.evaluate("scrollY")
    page.keyboard.press("ArrowDown")  # scrolls the page, which is what the reader is looking at
    page.wait_for_timeout(200)
    assert selected(page) == f"{1:012x}" and page.evaluate("scrollY") > before
    page.get_by_role("button", name="Back to the list").tap()
    page.wait_for_timeout(200)
    assert page.locator('#alerts tr[aria-current="true"]').evaluate(in_view)


@pytest.mark.browser
def test_back_works_for_an_alert_too_old_for_the_list(dashboard):
    page = dashboard([scan(i, seconds=i) for i in range(1, 1201)], width=390, height=700, has_touch=True, is_mobile=True)
    page.locator("#chart .hit").first.tap(position={"x": 12, "y": 14})
    page.wait_for_timeout(200)
    assert page.locator('#alerts tr[aria-current="true"]').count() == 0  # the list shows only the newest 500
    page.get_by_role("button", name="Back to the list").tap()
    page.wait_for_timeout(200)
    assert page.locator("#list").evaluate("e => { const r = e.getBoundingClientRect(); return r.top < innerHeight && r.bottom > 0; }")


@pytest.mark.browser
@pytest.mark.parametrize("width", [320, 601, 960])
def test_header_does_not_break_inside_a_phrase(dashboard, width):
    page = dashboard(ONE_OF_EACH, width=width)
    lines = """e => { const range = document.createRange(); range.selectNodeContents(e);
        const rects = [...range.getClientRects()]; return Math.max(...rects.map(r => r.top)) < Math.min(...rects.map(r => r.bottom)); }"""
    assert [page.locator(name).evaluate(lines) for name in ("h1", "#connection", "#totals")] == [True] * 3
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")


@pytest.mark.browser
def test_choices_show_in_a_high_contrast_theme(dashboard, browser):
    """Windows replaces the page's own colours, so a choice shown only by those would disappear."""
    page = dashboard(ONE_OF_EACH, forced_colors="active")
    look = "e => { const s = getComputedStyle(e); return s.backgroundColor + s.outlineStyle; }"
    choices = [page.get_by_role("button", name=name, exact=True).evaluate(look) for name in ("All severities", "High")]
    assert choices[0] != choices[1]
    assert rows(page).nth(0).evaluate(look) != rows(page).nth(1).evaluate(look)
    page.get_by_role("button", name="Port scan").click()  # the mouse stays on it, so its hover style applies as well
    for name in ("All severities", "Port scan"):  # Windows also draws a dark backing behind text, which can hide it
        assert contrast_on_screen(browser, page, page.get_by_role("button", name=name)) > 4.5


@pytest.mark.browser
def test_tab_title_counts_alerts_that_arrive_unseen(dashboard):
    page = dashboard([scan(1)])
    visibility = """hidden => { Object.defineProperty(document, "hidden", { value: hidden, configurable: true });
        document.dispatchEvent(new Event("visibilitychange")); }"""
    title = page.title()
    page.evaluate(visibility, True)
    page.add(scan(2))
    page.add(tunnel(3))
    page.locator(f'#alerts tr[data-id="{3:012x}"]').wait_for()
    assert page.title() == f"(2) {title}"
    page.evaluate(visibility, False)
    assert page.title() == title


@pytest.mark.browser
@pytest.mark.parametrize("width", [1440, 1280, 390])
def test_you_can_always_tell_which_alerts_are_still_open(dashboard, width):
    unknown = make(5, "new", "a_kind_of_alert_with_a_long_name_that_nobody_has_seen_yet", {}, {}, status="open")
    page = dashboard([scan(status="open"), arp(status="open"), flood(status="escalated"), tunnel(status="open"), unknown], width=width)
    assert page.locator("#alerts .open").evaluate_all(
        "found => found.map(e => { const r = e.getBoundingClientRect(), cell = e.closest('td').getBoundingClientRect();"
        " return r.width > 0 && r.right <= cell.right + 0.5; })") == [True] * 5


@pytest.mark.browser
@pytest.mark.parametrize("width", [1440, 1280, 390])
def test_the_end_of_a_long_address_stays_visible(dashboard, width):
    """The end is what tells two domains, or two IPv6 addresses, apart."""
    page = dashboard([tunnel(target="q7f3k9x2m4b8.cdn-static-assets.sign-in.example.co.uk"),
                      scan(source="2001:db8:85a3:8d3:1319:8a2e:370:7334"), arp()], width=width)
    shown = page.locator("#alerts tbody .mono").evaluate_all("""found => found.filter(e => e.offsetParent).map(e => {
        const texts = document.createTreeWalker(e, NodeFilter.SHOW_TEXT), range = document.createRange();
        while (texts.nextNode()) range.selectNodeContents(texts.currentNode);
        range.setStart(range.endContainer, Math.max(0, range.endContainer.length - 10));
        const end = range.getBoundingClientRect(), cell = e.closest("td").getBoundingClientRect();
        return [e.textContent, end.right <= cell.right + 0.5 && end.bottom <= cell.bottom + 0.5]; })""")
    assert len(shown) >= 6 and [name for name, visible in shown if not visible] == []


@pytest.mark.browser
def test_page_uses_the_stored_fonts(dashboard):
    page = dashboard([scan()])
    page.evaluate("document.fonts.ready.then(() => true)")
    loaded = page.evaluate("[...document.fonts].filter(f => f.status === 'loaded').map(f => f.family.replaceAll('\"', ''))")
    assert {"Plex Sans", "Plex Mono"} <= set(loaded)
