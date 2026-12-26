"""The web server: the page, its data, and the few things that may be changed."""
import asyncio
import ipaddress
import json
import re
import socket
import urllib.parse
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from pydantic import BaseModel, ConfigDict, StrictBool, StrictInt, StrictStr

from . import __version__, export

WEB = Path(__file__).parent / "web"
TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml"}


class Change(BaseModel):
    """What a user may say about a device. Only the fields that are sent are changed."""
    model_config = ConfigDict(extra="forbid")
    label: StrictStr | None = None
    kind: StrictStr | None = None
    parent: StrictInt | None = None
    notes: StrictStr | None = None
    known: StrictBool = False
    critical: StrictBool = False
    hidden: StrictBool = False
    forget_port: StrictInt | None = None


def create_app(store, settings, engine=None, alerts=None):
    """`engine` is None for the demo: then nothing is scanned and nothing can be changed."""
    app = FastAPI(title="Network Atlas", version=__version__, docs_url=None, redoc_url=None)
    editable = engine is not None and settings.editable
    names = {"localhost", socket.gethostname().lower(), *(h.lower() for h in settings.host_names)}
    policy = f"default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'self' {' '.join(settings.frames)}".strip()

    def host_known(host):
        """Only requests addressed to this computer by a known name: a foreign web page cannot read your map through your browser."""
        host = re.sub(r":\d+$", "", host or "").strip("[]").lower()
        try:
            return host in names or not ipaddress.ip_address(host).is_global
        except ValueError:
            return host in names

    @app.middleware("http")
    async def guard(request: Request, call_next):
        reply = None
        if not host_known(request.headers.get("host")):
            reply = JSONResponse({"detail": "unknown host name, see --host-name"}, 403)
        elif request.method not in ("GET", "HEAD"):
            origin, size = urllib.parse.urlsplit(request.headers.get("origin", "")).netloc, request.headers.get("content-length", "")
            if not editable or not origin or origin != request.headers.get("host"):
                reply = JSONResponse({"detail": "changes are switched off here, or the request came from another page"}, 403)
            elif request.headers.get("content-type", "").split(";")[0] != "application/json" or not size.isdigit() or int(size) > 4096:
                reply = JSONResponse({"detail": "expected a small JSON document"}, 413)
        reply = reply or await call_next(request)
        reply.headers.update({"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Content-Security-Policy": policy})
        return reply

    def everything():
        state = engine.state() if engine else {"scanning": None, "networks": sorted({d["network"] for d in store.picture()["devices"] if d["network"]}), "sources": {}}
        return {**store.picture(), **state, "version": __version__, "editable": editable, "demo": engine is None,
                "alerts": {"channels": sorted({c[0] for c in alerts.channels}), "topics": sorted(alerts.topics), "error": alerts.last_error} if alerts else {"channels": [], "topics": [], "error": ""}}

    def ids(number):
        device = next((d for d in store.picture()["devices"] if d["id"] == number), None)
        if not device:
            raise HTTPException(404, "no such device")
        return device

    @app.get("/health")
    def health():
        return {"ok": True, "program": "Network Atlas", "version": __version__}

    @app.get("/api/atlas")
    def atlas():
        return everything()

    @app.get("/api/devices")
    def devices():
        return store.picture()["devices"]

    @app.get("/api/devices/{number}")
    def device(number: int):
        return ids(number)

    @app.get("/api/traffic")
    def traffic(hours: int = 24):
        return store.traffic(min(max(hours, 1), 168))

    @app.get("/api/export.csv")
    def export_csv():
        return Response(export.as_csv(store.picture()), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": 'attachment; filename="network-atlas.csv"'})

    @app.get("/api/export.json")
    def export_json():
        return Response(json.dumps(export.rows(store.picture()), indent=1), media_type="application/json", headers={"Content-Disposition": 'attachment; filename="network-atlas.json"'})

    @app.get("/api/orrery.json")
    def orrery():
        return Response(json.dumps(export.orrery(store.picture())), media_type="application/json", headers={"Content-Disposition": 'attachment; filename="network-atlas-orrery.json"'})

    @app.get("/api/stream")
    async def stream(request: Request):
        """Server-sent events: the number of the newest state and the progress of a scan. The page then fetches what it needs."""
        async def lines():
            seen = -1
            while not await request.is_disconnected():
                if engine is None:
                    yield ": demo\n\n"
                    await asyncio.sleep(25)
                    continue
                if engine.version == seen:
                    try:
                        async with engine.news:
                            await asyncio.wait_for(engine.news.wait_for(lambda: engine.version != seen), 25)
                    except asyncio.TimeoutError:
                        yield ": still here\n\n"
                        continue
                seen = engine.version
                yield f"data: {json.dumps({'version': seen, 'scanning': engine.progress})}\n\n"
                await asyncio.sleep(0.5)  # a burst of news is one message
        return StreamingResponse(lines(), media_type="text/event-stream", headers={"X-Accel-Buffering": "no"})

    @app.post("/api/scan", status_code=202)
    async def scan():
        if not engine.ask_for_scan():
            raise HTTPException(409, "a scan is running already")
        return {"ok": True}

    @app.post("/api/devices/{number}/scan", status_code=202)
    async def scan_one(number: int):
        found = await asyncio.to_thread(ids, number)
        if not found["ip"]:
            raise HTTPException(409, "the address of this device is not known")
        engine.tasks = [t for t in engine.tasks if not t.done()]
        if len(engine.tasks) > 15:
            raise HTTPException(409, "several devices are being looked at already")
        engine.tasks.append(asyncio.create_task(engine.look_again(number, found["ip"])))
        return {"ok": True}

    def tried(action, *arguments):
        try:
            return action(*arguments)
        except KeyError:
            raise HTTPException(404, "no such device") from None
        except ValueError as error:
            raise HTTPException(400, str(error)[:120]) from None

    @app.patch("/api/devices/{number}")
    def edit(number: int, change: Change):
        tried(store.edit, number, change.model_dump(exclude_unset=True))
        return {"ok": True}

    @app.delete("/api/devices/{number}")
    def remove(number: int):
        tried(store.remove, number)
        return {"ok": True}

    @app.post("/api/known")
    def know_all():
        return {"changed": store.know_all()}

    @app.post("/api/alerts/test", status_code=202)
    def alert_test():
        if not alerts or not alerts.channels:
            raise HTTPException(409, "no channel is set up")
        alerts.tell("test", "Test", "This is what a message from Network Atlas looks like.")
        return {"ok": True}

    @app.get("/{path:path}")
    def page(path: str):
        path = path or "index.html"
        file = WEB / path
        if not re.fullmatch(r"(assets/)?[a-z]+\.(html|js|css|svg)", path) or not file.is_file():
            raise HTTPException(404, "not found")
        return FileResponse(file, media_type=TYPES[file.suffix])

    return app
