"""agent-switch: the killswitch for agent write access (web UI, Homepage tile, status API).

Only the admin switches: requests must come
through Traefik (peer address = the Traefik container) with authentik's X-authentik-username in AS_USERS.
"""
import hashlib
import ipaddress
import logging
import os
import re
import socket
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

import uvicorn
from jinja2 import Environment, FileSystemLoader, select_autoescape
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

import core
import grant
from worker import Worker

logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("agent-switch")

HERE = Path(__file__).parent
TZ = ZoneInfo(os.environ.get("TZ_DISPLAY", "Europe/Berlin"))
USERS = {u.strip() for u in os.environ.get("AS_USERS", "admin").split(",") if u.strip()}
TRUSTED_PROXY = [h.strip() for h in os.environ.get("AS_TRUSTED_PROXY", "traefik").split(",") if h.strip()]
DEV_USER = os.environ.get("AS_DEV_USER", "")  # local tests only: skip the proxy check
HOMEPAGE_ORIGIN = os.environ.get("AS_HOMEPAGE_ORIGIN", "https://homepage.example.lan")
PUBLIC_URL = os.environ.get("AS_PUBLIC_URL", "https://agent-switch.example.lan")
# same picture as the Homepage (settings.background.image in apps/k3s/homepage/values.yaml), so both look alike
BACKGROUND_URL = os.environ.get("AS_BACKGROUND_URL", "https://homepage.example.lan/background.jpg")
_bg = urlsplit(BACKGROUND_URL)
BACKGROUND_ORIGIN = f"{_bg.scheme}://{_bg.netloc}" if _bg.scheme in ("http", "https") and _bg.netloc else ""
# link to the documentation of each toolset (one Markdown note per target)
VAULT_NOTE = os.environ.get("AS_DOCS_URL", "https://docs.example.lan/mcp-server/")

LABELS = {"off": "aus", "read": "lesen", "write": "schreiben", "root": "root"}
CLASS_LABELS = {"lesen": "lesen", "schreiben": "schreiben", "ausfuehren": "ausführen", "immer": "immer",
                "root": "root"}


def local(dt, fmt="%H:%M"):
    if not dt:
        return ""
    return dt.astimezone(TZ).strftime(fmt)


def minutes_label(m):
    m = int(m)
    return f"{m} min" if m < 60 else f"{m // 60} h"


env = Environment(loader=FileSystemLoader(HERE / "templates"), autoescape=select_autoescape(["html"]))
## stylesheet URL changes with its content, so browsers never keep an old one
env.globals["asset_v"] = hashlib.sha256((HERE / "static" / "style.css").read_bytes()).hexdigest()[:10]
env.filters["local"] = local
env.filters["minutes"] = minutes_label
env.filters["isolocal"] = lambda v: local(core.parse(v))
_ISO = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)")
## events keep UTC (ISO) in the database; the pages show local time (Europe/Berlin)
env.filters["when"] = lambda v: local(core.parse(v), "%d.%m. %H:%M")
env.filters["localtext"] = lambda text: _ISO.sub(lambda m: local(core.parse(m.group(0)), "%d.%m. %H:%M"), text or "")
env.globals.update(LABELS=LABELS, CLASS_LABELS=CLASS_LABELS, VAULT_NOTE=VAULT_NOTE, HOMEPAGE_ORIGIN=HOMEPAGE_ORIGIN)

store = core.Store()
switch = core.Switch(store)
worker = Worker(switch)
tokens = grant.Tokens(grant.process_key())

_proxy_cache = {"at": 0.0, "ips": set()}


def proxy_ips():
    if time.monotonic() - _proxy_cache["at"] > 60:
        ips = set()
        for host in TRUSTED_PROXY:
            try:
                ipaddress.ip_network(host, strict=False)
                ips.add(host)
                continue
            except ValueError:
                pass
            try:
                for info in socket.getaddrinfo(host, None):
                    ips.add(info[4][0])
            except OSError:
                pass
        _proxy_cache.update(at=time.monotonic(), ips=ips)
    return _proxy_cache["ips"]


def from_proxy(peer):
    for entry in proxy_ips():
        try:
            if ipaddress.ip_address(peer) in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            continue
    return False


class Denied(Exception):
    pass


def user_of(request: Request):
    """Name of the authentik user, only for requests Traefik delivered after the authentik check."""
    if DEV_USER:
        return DEV_USER
    peer = request.client.host if request.client else ""
    if not from_proxy(peer):
        raise Denied(f"request from {peer} did not come through Traefik")
    user = request.headers.get("x-authentik-username", "")
    if user not in USERS:
        raise Denied(f"user {user or '(none)'} may not switch")
    return user


def check_origin(request: Request, strict=False):
    origin = request.headers.get("origin")
    if origin and origin.rstrip("/") != PUBLIC_URL.rstrip("/") and not DEV_USER:
        raise Denied(f"foreign origin {origin}")
    if strict and not DEV_USER:
        # grant links: the button must come from our own page, a form posted from elsewhere has no say
        site = request.headers.get("sec-fetch-site")
        if not origin and site != "same-origin":
            raise Denied("no Origin header")
        if site and site not in ("same-origin", "none"):
            raise Denied(f"cross-site request ({site})")


# the tile sits on the Homepage, which is English; the UI itself is German
L_DE = {"off": "aus", "read": "lesen", "write": "schreiben", "until": "bis", "grant": "Freigabe",
        "grants": "Freigaben", "all_read": "alles lesen"}
L_EN = {"off": "off", "read": "read", "write": "write", "until": "until", "grant": "grant",
        "grants": "grants", "all_read": "all read"}


def page(name, request, frame=False, **ctx):
    ctx.setdefault("L", L_EN if frame else L_DE)
    ctx.setdefault("snap", switch.snapshot())
    ctx.setdefault("errors", dict(worker.last_error))
    ctx.setdefault("bg", BACKGROUND_URL if BACKGROUND_ORIGIN and not frame else "")
    html = env.get_template(name).render(request=request, frame=frame, **ctx)
    ancestors = f"'self' {HOMEPAGE_ORIGIN}" if frame else "'self'"
    img = f"img-src 'self' {BACKGROUND_ORIGIN}; " if ctx["bg"] else ""
    return HTMLResponse(html, headers={
        "Content-Security-Policy": f"default-src 'self'; {img}style-src 'self' 'unsafe-inline'; "
                                   f"script-src 'self' 'unsafe-inline'; frame-ancestors {ancestors}",
        "Cache-Control": "no-store"})


def guarded(handler):
    async def wrapped(request: Request):
        try:
            user = user_of(request)
            if request.method == "POST":
                check_origin(request)
            return await handler(request, user)
        except Denied as e:
            log.warning("denied: %s", e)
            return Response(f"403: {e}", status_code=403, media_type="text/plain")
        except ValueError as e:
            return Response(f"400: {e}", status_code=400, media_type="text/plain")
    return wrapped


def back(request: Request, default="/"):
    target = request.query_params.get("back") or default
    if not target.startswith("/") or target.startswith("//"):
        target = default
    return RedirectResponse(target, status_code=303)


### ----------------------------------------------- ###
### pages                                           ###
### ----------------------------------------------- ###
async def index(request, user):
    return page("index.html", request, user=user, events=store.events(12))


async def kachel(request, user):
    return page("kachel.html", request, frame=True, user=user)


async def kachel_mcp(request, user):
    return page("kachel-mcp.html", request, frame=True, user=user, hidden=list(switch.cfg().get("tile_hidden") or []))


async def login(request, user):
    # popup from the Homepage tile authentik sends X-Frame-Options SAMEORIGIN, so the login cannot
    # run inside the iframe. The tile opens this route in a popup; once the forward auth let it through, the page tells
    # the Homepage (opener) to reload the iframe and closes itself.
    return page("login.html", request, user=user)


async def toolset_page(request, user):
    target = request.path_params["target"]
    cfg = switch.cfg()
    if target not in switch.switched(cfg) and target not in (cfg.get("always") or []) + (cfg.get("readonly") or []):
        return Response("unknown toolset", status_code=404)
    overrides = switch.overrides()
    snap = switch.snapshot()
    ts = next((t for t in snap["toolsets"] if t["target"] == target), None)
    mode = ts["mode"] if ts else "always"
    rows = []
    for row in switch.catalog(target):
        cls, source = switch.tool_class(target, row, cfg)
        ov = overrides.get((target, row["name"]))
        rows.append({"name": row["name"], "description": row["description"] or "", "cls": cls, "source": source,
                     "override": ov or "", "allowed": allowed_now(mode, cls, ov), "last_seen": row["last_seen"]})
    note = {"k3s": "kubernetes", "hashicorp-vault": "vault", "ssh": "ssh"}.get(target, target)
    return page("toolset.html", request, user=user, snap=snap, target=target, ts=ts, mode=mode, rows=rows,
                note_url=f"{VAULT_NOTE}{note}.md")


def allowed_now(mode, cls, ov):
    if mode == "always":
        return True
    if mode == "off" or ov == "gesperrt":
        return False
    if ov == "immer" or (cls in ("lesen", "immer") and ov != "bei-schreiben"):
        return True
    if mode == "write":
        if cls == "ausfuehren":
            return ov == "bei-schreiben"
        return cls != "root"
    return False


async def protokoll(request, user):
    return page("protokoll.html", request, user=user, events=store.events(500))


### ----------------------------------------------- ###
### actions                                         ###
### ----------------------------------------------- ###
async def set_toolset(request, user):
    form = await request.form()
    switch.set_toolset(form["target"], form["mode"], form.get("minutes"), user)
    worker.poke()
    return back(request)


async def set_device(request, user):
    form = await request.form()
    switch.set_device(form["name"], form["mode"], form.get("minutes"), user)
    worker.poke()
    return back(request)


async def set_tool(request, user):
    form = await request.form()
    switch.set_override(form["target"], form["name"], form.get("value", ""), user)
    worker.poke()
    return back(request, f"/toolset/{form['target']}")


async def all_read(request, user):
    switch.all_read(user)
    worker.poke()
    return back(request)


async def refresh_catalog(request, user):
    worker.poke(catalog=True)
    store.event(user, "Tool-Liste neu laden", "", "")
    return back(request)


async def grant_page(request, user):
    """Grant link from the chat shows the request; switching only with the button (POST)."""
    req = grant.parse(request.query_params, switch.cfg(), switch.devices())
    return grant_render(request, user, req, status=400 if req.errors else 200)


def grant_render(request, user, req, status=200, denied=""):
    snap = switch.snapshot()
    current = {t["target"]: t for t in snap["toolsets"]}
    current.update({d["name"]: d for d in snap["devices"]})
    until = snap["now"] + timedelta(minutes=req.minutes) if req.minutes else None
    token = tokens.issue(user, req.canonical()) if not req.errors and not denied else ""
    resp = page("grant.html", request, user=user, no_reload=True, snap=snap, req=req, current=current, until=until, token=token,
                fields=req.query(), denied=denied)
    resp.status_code = status
    return resp


async def grant_apply(request, user):
    check_origin(request, strict=True)
    form = await request.form()
    req = grant.parse(form, switch.cfg(), switch.devices())
    if req.errors:
        return grant_render(request, user, req, status=400)
    problem = tokens.check(user, req.canonical(), form.get("token", ""))
    if problem:
        log.warning("grant link refused for %s: %s", user, problem)
        return grant_render(request, user, req, status=403, denied=problem)
    for item in req.items:
        minutes = req.minutes if item.mode in ("write", "root") else None
        if item.kind == "toolset":
            switch.set_toolset(item.name, item.mode, minutes, user)
        else:
            switch.set_device(item.name, item.mode, minutes, user)
    detail = (f"{req.minutes // 60} h" if req.minutes >= 60 else f"{req.minutes} min") if req.minutes else "ohne Frist"
    detail += f" · {req.reason}" + (f" · von {req.von}" if req.von else "")
    store.event(user, "Freigabe per Link", ", ".join(i.key for i in req.items), detail)
    worker.poke()
    return RedirectResponse("/?freigegeben=1", status_code=303)


async def unpin(request, user):
    form = await request.form()
    name = form["name"]
    switch.device(name)
    pins = core.SSH_PINS_FILE
    if pins.exists():
        import json
        data = json.loads(pins.read_text(encoding="utf-8"))
        if data.pop(name, None):
            core.write_atomic(pins, json.dumps(data, indent=2, sort_keys=True))
            store.event(user, "Host-Key vergessen", name, "nächste Verbindung pinnt neu")
    return back(request)


### ----------------------------------------------- ###
### status API (Homepage tile, collapsed) and health ###
### ----------------------------------------------- ###
async def status(request):
    snap = switch.snapshot()
    write = [{"toolset": t["target"], "until": core.iso(t["until"]), "until_local": local(t["until"])}
             for t in snap["toolsets"] if t["mode"] == "write"]
    root = [{"device": d["name"], "until": core.iso(d["until"]), "until_local": local(d["until"])}
            for d in snap["devices"] if d["mode"] == "root"]
    read_ts = sum(1 for t in snap["toolsets"] if t["mode"] == "read")
    off_ts = sum(1 for t in snap["toolsets"] if t["mode"] == "off")
    read_dev = sum(1 for d in snap["devices"] if d["mode"] == "read")
    # English: the Homepage card shows summary and updated
    lines = [f"{w['toolset']} write until {w['until_local']}" for w in write]
    lines += [f"ssh {r['device']} root until {r['until_local']}" for r in root]
    return JSONResponse({
        "grants": len(write) + len(root),
        "state": "granted" if (write or root) else "read",
        "summary": " · ".join(lines) if lines else "all read",
        "write": write, "root": root,
        "toolsets_read": read_ts, "toolsets_off": off_ts, "devices_read": read_dev,
        "updated": local(snap["now"]),
        "errors": len(worker.last_error),
    }, headers={"Cache-Control": "no-store"})


async def healthz(request):
    ok = core.OUT_CONFIG.exists()
    return JSONResponse({"ok": ok, "errors": list(worker.last_error)}, status_code=200 if ok else 503)


app = Starlette(routes=[
    Route("/", guarded(index)),
    Route("/kachel", guarded(kachel)),
    Route("/kachel/mcp", guarded(kachel_mcp)),
    Route("/login", guarded(login)),
    Route("/toolset/{target}", guarded(toolset_page)),
    Route("/protokoll", guarded(protokoll)),
    Route("/grant", guarded(grant_page), methods=["GET"]),
    Route("/grant", guarded(grant_apply), methods=["POST"]),
    Route("/set/toolset", guarded(set_toolset), methods=["POST"]),
    Route("/set/device", guarded(set_device), methods=["POST"]),
    Route("/set/tool", guarded(set_tool), methods=["POST"]),
    Route("/set/all-read", guarded(all_read), methods=["POST"]),
    Route("/set/unpin", guarded(unpin), methods=["POST"]),
    Route("/catalog/refresh", guarded(refresh_catalog), methods=["POST"]),
    Route("/api/status", status),
    Route("/healthz", healthz),
    Mount("/static", StaticFiles(directory=HERE / "static"), name="static"),
])


def main():
    # first render before the gateway starts (it waits for this service to be healthy)
    switch.expire()
    core.render_files(switch)
    worker.start()
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "8080")), proxy_headers=False,
                access_log=False, log_level="warning")


if __name__ == "__main__":
    main()
