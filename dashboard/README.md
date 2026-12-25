# Dashboard

Shows alerts as they arrive: a timeline with a lane for each detector, the list, and the selected alert with its evidence and ATT&CK technique.

```
pip install -e ".[dashboard]"
python -m dashboard                          # follows runs/, where the lab writes
python -m dashboard --alerts alerts.jsonl    # or one file from `nids live` or `nids pcap`
```

Open <http://127.0.0.1:8000>. It runs on your computer, outside the lab network, and reads the alert files through the shared `runs/` folder. If you write a file again from the start, the page picks up the new alerts and keeps the old ones until you restart it.

## Reading the page

- **Shapes and colours:** a red triangle is high severity and an amber circle is medium. Those two colours mean nothing else. Cyan means live, or something you can press.
- **Open alerts** have a dotted line on the timeline, and say that their numbers aren't final. The sensor writes an alert when it is raised, when it becomes high severity and when it closes, and nothing in between.
- **The bar** compares what was seen with the limit that fired. It is left out when there is nothing to compare, such as a single MAC address change.
- **Selection:** the newest alert is selected until you pick one. After that, new alerts are highlighted once but never take over. While you move the mouse over the list, new rows wait behind a button, so the one you are about to click doesn't move.
- **Filters:** click a lane name to see one detector, and again to go back. The timeline draws alerts that are too close to tell apart as one mark; the list has each one, up to the newest 500.
- **Keys:** the up and down arrows move through alerts. `Enter` goes into the selected one, where the arrows scroll, and `Escape` comes back. `/` starts a search and `Escape` clears it.
- **Theme:** dark or light, following your computer's setting. Reduced motion and high-contrast themes work too.

## The Explain button

Without an API key it shows a saved example for that kind of alert, and says so. The examples were written during development, not returned by the API.

With credentials it asks Claude about the selected alert. This is billed to your Claude Console account, separately from a Claude subscription:

```
ant auth login && export ANTHROPIC_PROFILE=default   # or set ANTHROPIC_API_KEY
```

The `ant` CLI is described at <https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart>. Set a spending limit in the Console. The dashboard also stops after 50 requests per start, and keeps answers in `runs/explanations.json` so the same alert is never paid for twice.

It uses Claude Opus 5.6 (`claude-opus-5-6`), which keeps requests for 30 days, with structured outputs so the answer always has the same fields. If a safety check declines a security topic, the API retries on a fallback model.

**Not tested:** the live path has been tested with the real SDK against a local stand-in, not against the real API.

## Why it is built this way

- **Alert text is hostile.** Anyone can put instructions or HTML in a DNS name. Text goes to Claude as labelled, shortened JSON, and to the page as plain text only, with invisible and text-reordering characters spelled out, such as `\u202e`. Tests send hostile hostnames down both paths, including through a real browser.
- **Claude explains, it never acts.** It gets no tools, and there is no code that blocks a host, changes a threshold or closes an alert.
- **Only alert fields are sent,** never packets.
- **It is local.** It listens on `127.0.0.1` and refuses other host names. Another website can't trigger a paid request, because the button sends a header that browsers won't let other sites add.
- **Nothing loads from outside.** Scripts, styles and fonts come from this folder, and the security headers block everything else. The fonts are IBM Plex, unmodified, under the [SIL Open Font License](static/fonts/LICENSE.txt).
