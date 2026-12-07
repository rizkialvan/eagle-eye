import asyncio
import hashlib
import hmac
import json
import time
from pathlib import Path

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import auth as auth_mod
from . import config
from .ingest import Ingest
from .report import build_report, to_csv
from .routeros import Router
from .sessions import Manager
from .taxonomy import Taxonomy

BASE = Path(__file__).parent
app = FastAPI(title="Eagle-Eye")
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")
templates = Jinja2Templates(directory=str(BASE / "templates"))

ingest = Ingest()
router = Router()
taxonomy = Taxonomy.open(config.TAXONOMY_DB)
manager = Manager(ingest, router, taxonomy)

_login_attempts = {}


def _sign(user, ts):
    return hmac.new(config.SECRET.encode(), ("%s.%s" % (user, ts)).encode(), hashlib.sha256).hexdigest()


def _cookie_ok(request):
    raw = request.cookies.get("ee")
    if not raw:
        return None
    try:
        user, ts, sig = raw.split(".", 2)
    except ValueError:
        return None
    if not hmac.compare_digest(sig, _sign(user, ts)):
        return None
    if time.time() - int(ts) > 12 * 3600:
        return None
    return user


def _guard(request):
    user = _cookie_ok(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    return None


@app.on_event("startup")
async def _startup():
    await ingest.start()
    asyncio.create_task(manager.watchdog())
    try:
        await manager.reconcile_sniffer()
    except Exception:  # noqa: BLE001
        pass


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    return templates.TemplateResponse(request, "login.html", {"error": None})


@app.post("/login")
async def login_submit(request: Request, username: str = Form(...), password: str = Form(...)):
    ip = request.client.host if request.client else "?"
    now = time.time()
    attempts = [t for t in _login_attempts.get(ip, []) if now - t < 60]
    if len(attempts) >= 5:
        return templates.TemplateResponse(request, "login.html", {"error": "Terlalu banyak percobaan. Tunggu 1 menit."}, status_code=429)
    ok = auth_mod.verify(username, password)
    if not ok:
        attempts.append(now)
        _login_attempts[ip] = attempts
        return templates.TemplateResponse(request, "login.html", {"error": "Username atau password salah."}, status_code=401)
    ts = str(int(now))
    resp = RedirectResponse("/", status_code=303)
    resp.set_cookie("ee", "%s.%s.%s" % (username, ts, _sign(username, ts)), httponly=True, samesite="lax", max_age=12 * 3600)
    return resp


@app.post("/logout")
async def logout():
    resp = RedirectResponse("/login", status_code=303)
    resp.delete_cookie("ee")
    return resp


@app.get("/password", response_class=HTMLResponse)
async def password_page(request: Request):
    redirect = _guard(request)
    if redirect:
        return redirect
    return templates.TemplateResponse(request, "password.html", {"user": _cookie_ok(request), "error": None, "done": False})


@app.post("/password")
async def password_submit(request: Request, current: str = Form(...), new: str = Form(...), confirm: str = Form(...)):
    redirect = _guard(request)
    if redirect:
        return redirect
    user = _cookie_ok(request)
    error = None
    if new != confirm:
        error = "Konfirmasi password tidak sama."
    elif len(new) < 8:
        error = "Password baru minimal 8 karakter."
    elif not auth_mod.verify(user, current):
        error = "Password saat ini salah."
    if error:
        return templates.TemplateResponse(request, "password.html", {"user": user, "error": error, "done": False}, status_code=400)
    auth_mod.change_password(user, new)
    return templates.TemplateResponse(request, "password.html", {"user": user, "error": None, "done": True})


@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    redirect = _guard(request)
    if redirect:
        return redirect
    try:
        clients = await router.active_ppp()
        router_error = None
    except Exception as exc:  # noqa: BLE001
        clients = []
        router_error = str(exc)[:200]
    return templates.TemplateResponse(request, "index.html", {
        "user": _cookie_ok(request),
        "clients": clients,
        "router_error": router_error,
        "active": manager.active(),
        "max_min": config.MAX_SESSION_SEC // 60,
    })


@app.post("/sessions")
async def create_session(request: Request, client_ip: str = Form(...), mode: str = Form(...), duration_min: int = Form(...)):
    redirect = _guard(request)
    if redirect:
        return redirect
    try:
        session = await manager.create(client_ip, mode, duration_min * 60)
    except Exception as exc:  # noqa: BLE001
        return templates.TemplateResponse(request, "index.html", {
            "user": _cookie_ok(request), "clients": [], "router_error": str(exc), "active": manager.active(), "max_min": 60,
        }, status_code=400)
    return RedirectResponse("/s/%s" % session.id, status_code=303)


@app.get("/s/{sid}", response_class=HTMLResponse)
async def session_page(request: Request, sid: str):
    redirect = _guard(request)
    if redirect:
        return redirect
    session = manager.sessions.get(sid)
    if session is None:
        return templates.TemplateResponse(request, "report.html", {"user": _cookie_ok(request), "report": None, "session": None}, status_code=404)
    manager.touch(sid)
    if session.state == "running":
        template = "capture_live.html" if session.mode == "capture" else "live.html"
        return templates.TemplateResponse(request, template, {"user": _cookie_ok(request), "session": session})
    return templates.TemplateResponse(request, "report.html", {"user": _cookie_ok(request), "session": session, "report": session.report})


@app.get("/s/{sid}/live")
async def live_stream(request: Request, sid: str):
    if not _cookie_ok(request):
        return Response(status_code=401)

    async def gen():
        while True:
            session = manager.sessions.get(sid)
            if session is None:
                yield "event: gone\ndata: {}\n\n"
                break
            manager.touch(sid)
            payload = session.snapshot(taxonomy)
            yield "data: %s\n\n" % json.dumps(payload)
            if session.state != "running":
                break
            if await request.is_disconnected():
                break
            await asyncio.sleep(2)

    return StreamingResponse(gen(), media_type="text/event-stream", headers={"Cache-Control": "no-store"})


@app.post("/s/{sid}/stop")
async def stop_session(request: Request, sid: str):
    redirect = _guard(request)
    if redirect:
        return redirect
    await manager.stop(sid)
    return RedirectResponse("/s/%s" % sid, status_code=303)


@app.post("/s/{sid}/purge")
async def purge_session(sid: str):
    await manager.purge(sid)
    return Response(status_code=204)


@app.get("/s/{sid}/report.json")
async def report_json(request: Request, sid: str):
    if not _cookie_ok(request):
        return Response(status_code=401)
    session = manager.sessions.get(sid)
    if session is None:
        return JSONResponse({"error": "not found"}, status_code=404)
    manager.touch(sid)
    if session.mode == "capture" and session.state == "running":
        report = build_report(session, taxonomy)
    else:
        report = session.report or build_report(session, taxonomy)
    payload = dict(report)
    payload.update({
        "state": session.state,
        "elapsed": int(time.time() - session.started_at),
        "remaining": max(0, int(session.started_at + session.duration - time.time())),
    })
    return JSONResponse(payload)


@app.get("/s/{sid}/export.csv")
async def export_csv(request: Request, sid: str):
    if not _cookie_ok(request):
        return Response(status_code=401)
    session = manager.sessions.get(sid)
    if session is None or not session.report:
        return Response(status_code=404)
    data = to_csv(session.report)
    stamp = time.strftime("%Y%m%d-%H%M")
    return Response(data, media_type="text/csv", headers={
        "Content-Disposition": 'attachment; filename="eagle-eye-%s-%s.csv"' % (session.client_ip, stamp)
    })


@app.get("/health")
async def health():
    status = {}
    try:
        status = await router.sniffer_status()
    except Exception as exc:  # noqa: BLE001
        status = {"error": str(exc)[:120]}
    return {
        "ok": True,
        "ingest": ingest.stats(),
        "sessions": [s.id for s in manager.active()],
        "retained": len(manager.retained()),
        "sniffer": {"running": status.get("running"), "streaming": status.get("streaming-enabled")},
    }
