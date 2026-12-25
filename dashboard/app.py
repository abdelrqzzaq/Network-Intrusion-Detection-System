"""python -m dashboard [--alerts runs] [--port 8000]"""
import argparse
import asyncio
import json
from pathlib import Path

import uvicorn
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from dashboard.explain import Explainer, ExplainError
from dashboard.store import AlertStore

STATIC = Path(__file__).with_name("static")
POLL_SECONDS = 0.5
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; "
                               "connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-cache",
}


def create_app(alerts, explainer):
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    store = AlertStore(alerts)
    # Only answer to local names, so a website can't reach this page through a DNS trick.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])

    @app.middleware("http")
    async def add_headers(request, call_next):
        response = await call_next(request)
        response.headers.update(HEADERS)
        return response

    @app.get("/")
    def page():
        return FileResponse(STATIC / "index.html")

    @app.get("/api/status")
    def status():
        return {"live_explanations": explainer.live, "following": str(alerts)}

    @app.get("/api/alerts")
    def alerts_now():
        return store.all()

    @app.get("/api/stream")
    async def stream():
        async def events():
            sequence, first = 0, True
            while True:
                changed = await asyncio.to_thread(store.since, sequence)
                if changed or first:  # the first message, even an empty one, tells the page what is not new
                    sequence, first = changed[-1][0] if changed else 0, False
                    yield f"data: {json.dumps([alert for _, alert in changed])}\n\n"
                await asyncio.sleep(POLL_SECONDS)
        return StreamingResponse(events(), media_type="text/event-stream")

    @app.post("/api/alerts/{alert_id}/explain")
    def explain(alert_id: str, x_nids: str | None = Header(None)):
        # Browsers won't let another website send this header, so only our page can spend API money.
        if x_nids is None:
            raise HTTPException(403, "Missing X-NIDS header.")
        alert = store.get(alert_id)
        if alert is None:
            raise HTTPException(404, "No such alert.")
        try:
            return explainer.explain(alert)
        except ExplainError as error:
            raise HTTPException(502, str(error)) from None

    app.mount("/static", StaticFiles(directory=STATIC))
    return app


def main():
    parser = argparse.ArgumentParser(prog="dashboard", description="Shows alerts as they arrive, on this computer only.")
    parser.add_argument("--alerts", default="runs", help="an alerts.jsonl file, or a folder of runs (default: runs)")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    explainer = Explainer(cache=Path("runs/explanations.json"))
    print(f"Dashboard: http://127.0.0.1:{args.port}  "
          f"(explanations: {'Claude API' if explainer.live else 'saved examples, no API key set'})")
    uvicorn.run(create_app(args.alerts, explainer), host="127.0.0.1", port=args.port, log_level="warning")
