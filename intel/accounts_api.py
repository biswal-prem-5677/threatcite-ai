"""Account routes. Mounted only when USERS_ENABLED=1."""
import html, json, logging, os, threading, time
from contextlib import closing
from urllib.parse import urlparse
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel, Field
from . import accounts as acc

router, log, COOKIE = APIRouter(), logging.getLogger("intel"), "tc_session"
GENERIC = {"ok": True, "message": "If that address is valid, a sign-in link is on its way."}

def users_db_path():
    return os.environ.get("INTEL_USERS_DB", "data/users.db")

def mailer():
    return acc.Mailer() if os.environ.get("SMTP_HOST") else acc.LogMailer()

def check_config():
    base = os.environ.get("BASE_URL", "")
    if len(os.environ.get("SECRET_KEY", "")) < 32:
        raise RuntimeError("USERS_ENABLED=1 needs SECRET_KEY of at least 32 characters")
    if not base.startswith(("https://", "http://localhost")):
        raise RuntimeError("USERS_ENABLED=1 needs BASE_URL set to your public https address")
    if not base.startswith("http://localhost") and not (os.environ.get("SMTP_HOST") and os.environ.get("MAIL_FROM")):
        raise RuntimeError("USERS_ENABLED=1 needs SMTP_HOST and MAIL_FROM to send sign-in links")
    if base.startswith("https://") and not os.environ.get("PRIVACY_URL", "").startswith("https://"):
        raise RuntimeError("USERS_ENABLED=1 on a public address needs PRIVACY_URL set to the https link of your privacy policy")

def get_db():
    db = acc.connect(users_db_path())
    try:
        yield db
    finally:
        db.close()

def same_origin(request: Request):
    origin = request.headers.get("origin")
    if origin and urlparse(origin).netloc != request.headers.get("host", ""):
        raise HTTPException(403, "Cross-site request blocked")

def current(request: Request, db=Depends(get_db)):
    user = acc.user_for(db, request.cookies.get(COOKIE))
    if not user:
        raise HTTPException(401, "Sign in first")
    return user

def shell(body):
    return HTMLResponse("<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
                        "<title>threatcite-ai</title><body style='font:16px system-ui;max-width:32rem;margin:3rem auto;padding:0 1rem'>" + body)

class Email(BaseModel):
    email: str = Field(max_length=254)

class Watch(BaseModel):
    terms: list[str] = Field(max_length=100)

@router.post("/api/auth/request")
def request_link(body: Email, db=Depends(get_db), _=Depends(same_origin)):
    try:
        res = acc.request_link(db, body.email)
    except ValueError:
        return GENERIC  # the same answer for every address, so nobody can probe which ones exist
    if res:
        email, token = res
        try:
            mailer().send(email, "Your threatcite-ai sign-in link",
                          f"Sign in: {os.environ['BASE_URL']}/auth/verify?token={token}\n\nThe link works once and expires in 15 minutes. If you did not ask for it, ignore this email.")
        except Exception:
            log.exception("sign-in email failed")
    return GENERIC

@router.get("/auth/verify", response_class=HTMLResponse)
def verify_page(token: str = Query(..., max_length=100)):
    # A button, not an automatic login: mail scanners that open links cannot use up the token.
    return shell(f"<h1>Sign in</h1><form method=post action='/auth/verify?token={html.escape(token, quote=True)}'><button>Sign in to threatcite-ai</button></form>")

@router.post("/auth/verify")
def verify(token: str = Query(..., max_length=100), db=Depends(get_db), _=Depends(same_origin)):
    sid = acc.redeem(db, token)
    if not sid:
        return HTMLResponse("This link was already used or has expired. Request a new one.", status_code=400)
    r = RedirectResponse("/?m=alerts", 303)
    r.set_cookie(COOKIE, sid, max_age=acc.SESSION_DAYS * 86400, httponly=True, samesite="lax", path="/",
                 secure=os.environ.get("BASE_URL", "").startswith("https://"))
    return r

@router.post("/api/auth/logout")
def logout(request: Request, db=Depends(get_db), _=Depends(same_origin)):
    sid = request.cookies.get(COOKIE)
    if sid:
        with db:
            db.execute("DELETE FROM session WHERE hash=?", (acc.h(sid),))
    r = JSONResponse({"ok": True})
    r.delete_cookie(COOKIE, path="/")
    return r

@router.get("/api/me")
def me(user=Depends(current), db=Depends(get_db)):
    plan = acc.plan_of(user)
    return {"email": user["email"], "plan": plan, "limit": acc.PLANS[plan]["terms"], "terms": acc.terms(db, user["id"]),
            "subscribed": bool(user["subscribed"])}

@router.put("/api/me/watch")
def watch(body: Watch, user=Depends(current), db=Depends(get_db), _=Depends(same_origin)):
    try:
        return {"terms": acc.set_terms(db, user, body.terms)}
    except ValueError as e:
        raise HTTPException(422, str(e))

@router.delete("/api/me")
def delete_me(user=Depends(current), db=Depends(get_db), _=Depends(same_origin)):
    acc.delete_user(db, user["id"])
    r = JSONResponse({"ok": True})
    r.delete_cookie(COOKIE, path="/")
    return r

@router.get("/auth/unsubscribe", response_class=HTMLResponse)
def unsub_page(u: str = Query(..., max_length=12), t: str = Query(..., max_length=64)):
    return shell(f"<h1>Unsubscribe</h1><form method=post action='/auth/unsubscribe?u={html.escape(u, quote=True)}&t={html.escape(t, quote=True)}'><button>Stop all emails</button></form>")

@router.post("/auth/unsubscribe")
def unsub(u: str = Query(..., max_length=12), t: str = Query(..., max_length=64), db=Depends(get_db)):
    if not (u.isdigit() and acc.unsubscribe(db, os.environ["SECRET_KEY"], int(u), t)):
        return HTMLResponse("Invalid link.", status_code=400)
    return shell("<h1>Unsubscribed</h1><p>No more emails will be sent.</p>")

def start_briefs(kev_db, every=3600):
    def loop():
        while True:
            try:
                with closing(acc.connect(users_db_path())) as db:
                    sent = acc.send_briefs(db, kev_db, mailer(), os.environ["BASE_URL"], os.environ["SECRET_KEY"])
                log.info(json.dumps({"event": "briefs", "sent": sent}))
            except Exception:
                log.exception("brief run failed")
            time.sleep(every)
    threading.Thread(target=loop, daemon=True, name="briefs").start()
