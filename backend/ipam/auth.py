"""Authentifizierung: Web-Sessions (Cookie), API-Tokens (Bearer), Rollen, TOTP."""
import hashlib
import secrets
from datetime import datetime, timedelta, timezone

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, InvalidHashError
from fastapi import Depends, HTTPException, Request
from sqlalchemy.orm import Session

from . import config
from .db import get_db
from .models import ApiToken, User, WebSession

COOKIE = "ipam_session"
ROLES = {"reader": 0, "editor": 1, "admin": 2}
ROLE_NAMES = {"reader": "Leser", "editor": "Bearbeiter", "admin": "Administrator"}
_ph = PasswordHasher()


def hash_password(pw: str) -> str:
    if len(pw) < 8:
        raise HTTPException(400, "Das Passwort muss mindestens 8 Zeichen lang sein")
    return _ph.hash(pw)


def verify_password(h: str, pw: str) -> bool:
    try:
        return _ph.verify(h, pw)
    except (VerificationError, InvalidHashError):
        return False


def sha(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_session(db: Session, user: User, client: str) -> str:
    token = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc)
    db.query(WebSession).filter(WebSession.expires_at < now).delete()
    db.add(WebSession(id=sha(token), user_id=user.id, expires_at=now + timedelta(hours=config.SESSION_HOURS),
                      client=client[:64]))
    user.last_login = now
    db.commit()
    return token


def new_api_token() -> tuple[str, str, str]:
    token = "ipam_" + secrets.token_urlsafe(32)
    return token, sha(token), token[:12]


def _aware(dt):
    return dt if dt is None or dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def current_user(request: Request, db: Session = Depends(get_db)) -> User:
    now = datetime.now(timezone.utc)
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        tok = db.query(ApiToken).filter(ApiToken.token_hash == sha(auth[7:].strip())).first()
        if not tok or (tok.expires_at and _aware(tok.expires_at) < now) or not tok.user.active:
            raise HTTPException(401, "Ungueltiges API-Token")
        if not tok.last_used or (now - _aware(tok.last_used)).total_seconds() > 60:
            tok.last_used = now
            db.commit()
        request.state.via_token = True
        return tok.user
    cookie = request.cookies.get(COOKIE)
    if cookie:
        s = db.get(WebSession, sha(cookie))
        if s and _aware(s.expires_at) > now:
            user = db.get(User, s.user_id)
            if user and user.active:
                # CSRF-Schutz: schreibende Requests per Cookie brauchen den Header des Frontends
                if request.method not in ("GET", "HEAD", "OPTIONS") and \
                        request.headers.get("x-requested-with") != "ipam":
                    raise HTTPException(403, "CSRF-Pruefung fehlgeschlagen")
                request.state.via_token = False
                return user
    raise HTTPException(401, "Nicht angemeldet")


def require(role: str):
    def dep(user: User = Depends(current_user)) -> User:
        if ROLES.get(user.role, -1) < ROLES[role]:
            raise HTTPException(403, f"Dafuer ist die Rolle '{ROLE_NAMES[role]}' erforderlich")
        return user
    return dep


reader = require("reader")
editor = require("editor")
admin = require("admin")
