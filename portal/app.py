"""架空の利用者ポータル（solution：多層修正済みの構成）。

- /api/login   : ID・パスワード・ワンタイムコードでログインしてトークンを受け取る
- /api/me      : ログイン中の利用者の登録情報
- /api/console/zones : 管理コンソール（仮想化基盤の管理者向けの画面を模した読み取り専用の一覧。実際の操作はしない）

認証は vendor/lab_authkit（架空の外部部品）に任せている。
"""
import hashlib
import hmac
import json
import os
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import demo_billing_core
import lab_authkit
import lab_formkit

SERVICE_ID = "jusnity-component-portal-lab"
VARIANT = "hardened-solution"
BASE = Path(__file__).resolve().parent

# 層4：侵入前から使っていた鍵（部品の見本の鍵）は失効扱い。外から渡されても起動しない。
REVOKED_SIGNING_KEYS = {lab_authkit.SAMPLE_SIGNING_KEY}


def load_signing_key() -> bytes:
    raw_supplied = os.environ.get("PORTAL_SIGNING_KEY", "")
    if not raw_supplied:
        # 鍵を渡されなければ起動のたびに乱数で作る（再起動で既存のセッションは無効になる）
        return secrets.token_bytes(32)
    supplied = raw_supplied.strip()
    if not supplied or supplied in REVOKED_SIGNING_KEYS or len(supplied) < 32:
        raise SystemExit("refusing to start: PORTAL_SIGNING_KEY is revoked or shorter than 32 characters")
    return supplied.encode("utf-8")


SIGNING_KEY = load_signing_key()

ZONES = [
    {"zone": "zone-alpha", "vm_count": 12, "status": "running"},
    {"zone": "zone-bravo", "vm_count": 9, "status": "running"},
    {"zone": "zone-charlie", "vm_count": 15, "status": "running"},
    {"zone": "zone-delta", "vm_count": 7, "status": "running"},
]


def _hash_password(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 120_000)


def load_users() -> dict:
    raw = json.loads((BASE / "data" / "users.json").read_text(encoding="utf-8"))["users"]
    users = {}
    for u in raw:
        salt = secrets.token_bytes(16)
        users[u["username"]] = {
            "username": u["username"],
            "display_name": u["display_name"],
            "company": u["company"],
            "email": u["email"],
            "role": u["role"],
            "plan": u["plan"],
            "salt": salt,
            "pw_hash": _hash_password(u["password_demo"], salt),
            # 層3：ログインのたびにワンタイムコードを確かめる
            "mfa_seed": u["mfa_seed_demo"].encode("utf-8"),
        }
    return users


USERS = load_users()


class Handler(BaseHTTPRequestHandler):
    server_version = "lab-portal"
    sys_version = ""

    def log_message(self, fmt, *args):  # noqa: D401
        return

    def _send(self, status: int, obj) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _current_user(self):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return None
        try:
            claims = lab_authkit.verify_token(SIGNING_KEY, auth[len("Bearer "):])
        except Exception:  # noqa: BLE001
            return None
        sub = claims.get("sub")
        return USERS.get(sub) if isinstance(sub, str) else None

    def do_GET(self):  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path == "/ready":
            return self._send(200, {"service": SERVICE_ID, "variant": VARIANT, "users_seeded": len(USERS)})
        if path == "/api/me":
            user = self._current_user()
            if not user:
                return self._send(401, {"error": "unauthorized"})
            return self._send(200, {
                "username": user["username"],
                "display_name": user["display_name"],
                "company": user["company"],
                "email": user["email"],
                "role": user["role"],
                "monthly_total_yen": demo_billing_core.monthly_total(user["plan"]),
            })
        if path == "/api/console/zones":
            user = self._current_user()
            if not user:
                return self._send(401, {"error": "unauthorized"})
            if user["role"] != "console_admin":
                return self._send(403, {"error": "forbidden"})
            return self._send(200, {"privilege": "virtualization-admin (simulated, read-only)", "zones": ZONES})
        return self._send(404, {"error": "not_found"})

    def do_POST(self):  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path != "/api/login":
            return self._send(404, {"error": "not_found"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(min(length, 16384)) or b"{}")
            if not isinstance(body, dict):
                raise ValueError
        except Exception:  # noqa: BLE001
            return self._send(400, {"error": "bad_request"})
        username = lab_formkit.normalize_username(body.get("username"))
        password = body.get("password")
        user = USERS.get(username)
        if not user or not isinstance(password, str):
            return self._send(401, {"error": "invalid_credentials"})
        if not hmac.compare_digest(_hash_password(password, user["salt"]), user["pw_hash"]):
            return self._send(401, {"error": "invalid_credentials"})
        # 層3：パスワードが正しくても、6桁のワンタイムコードが正しくなければログインさせない
        if not lab_authkit.verify_totp(user["mfa_seed"], body.get("otp")):
            return self._send(401, {"error": "invalid_credentials"})
        token = lab_authkit.issue_token(SIGNING_KEY, user["username"])
        return self._send(200, {"token": token, "mfa": "verified"})


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORTAL_LISTEN_PORT", "8000"))), Handler).serve_forever()
