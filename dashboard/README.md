# Dashboard

Shows alerts as they arrive, with the evidence and the ATT&CK technique for each one.

```
pip install -e ".[dashboard]"
python -m dashboard                          # follows runs/, where the lab writes
python -m dashboard --alerts alerts.jsonl    # or one file from `nids live` or `nids pcap`
```

Open <http://127.0.0.1:8000>. It runs on your computer, outside the lab network, and reads the alert files through the shared `runs/` folder.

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

- **Alert text is hostile.** Anyone can put instructions or HTML in a DNS name. Text goes to Claude as labelled, shortened JSON, and to the page as plain text only. A test sends a hostile hostname down both paths, including through a real browser.
- **Claude explains, it never acts.** It gets no tools, and there is no code that blocks a host, changes a threshold or closes an alert.
- **Only alert fields are sent,** never packets.
- **It is local.** It listens on `127.0.0.1` and refuses other host names. Another website can't trigger a paid request, because the button sends a header that browsers won't let other sites add.
