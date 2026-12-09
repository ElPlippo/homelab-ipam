"""Kommandozeile: python -m ipam.cli <befehl>

  create-admin <benutzer> [passwort]   Administrator anlegen (ohne Passwort: zufaellig)
  reset-password <benutzer> [passwort] Passwort zuruecksetzen (und 2FA deaktivieren)
  deploy                               Konfiguration sofort vollstaendig ausrollen
"""
import secrets
import sys

from .auth import hash_password
from .db import init_db, session_scope
from .models import User


def main(argv):
    if not argv:
        print(__doc__)
        return 1
    init_db()
    cmd = argv[0]
    if cmd in ("create-admin", "reset-password") and len(argv) >= 2:
        pw = argv[2] if len(argv) > 2 else secrets.token_urlsafe(12)
        with session_scope() as db:
            u = db.query(User).filter(User.username == argv[1].lower()).first()
            if cmd == "create-admin":
                if u:
                    print("Benutzer existiert bereits")
                    return 1
                db.add(User(username=argv[1].lower(), display_name="Administrator", role="admin",
                            password_hash=hash_password(pw)))
            else:
                if not u:
                    print("Benutzer nicht gefunden")
                    return 1
                u.password_hash = hash_password(pw)
                u.totp_enabled, u.totp_secret = False, None
        print(f"Benutzer: {argv[1].lower()}\nPasswort: {pw}")
        return 0
    if cmd == "deploy":
        from .deploy import deploy_now
        import json
        print(json.dumps(deploy_now(force=True), indent=2, ensure_ascii=False))
        return 0
    print(__doc__)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
