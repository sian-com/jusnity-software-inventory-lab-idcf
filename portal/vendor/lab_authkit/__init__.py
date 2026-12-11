"""lab_authkit: このラボ専用の架空の認証部品（実在の OSS ではありません）。

ポータルの認証システムが取り込んでいる「外部の部品」という役回りの教材コード。
トークンの発行・検証と、時刻ベースのワンタイムコード（TOTP）の検証を提供する。
"""
import base64
import hashlib
import hmac
import json
import struct
import time

__version__ = "1.4.2"
COMPONENT_NAME = "lab_authkit"
COMPONENT_TYPE = "oss"

# 部品の説明書に載っている見本の鍵。本番で使ってはいけない。
SAMPLE_SIGNING_KEY = "lab-authkit-sample-signing-key"


class TokenError(Exception):
    pass


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _key_bytes(key) -> bytes:
    return key if isinstance(key, bytes) else str(key).encode("utf-8")


def _sign(key, message: str) -> str:
    return hmac.new(_key_bytes(key), message.encode("ascii"), hashlib.sha256).hexdigest()


def issue_token(key, sub: str, ttl: int = 3600, now: float | None = None) -> str:
    now_i = int(now if now is not None else time.time())
    body = json.dumps({"sub": sub, "iat": now_i, "exp": now_i + ttl}, separators=(",", ":"))
    head = "v2." + _b64e(body.encode("utf-8"))
    return head + "." + _sign(key, head)


def verify_token(key, token, now: float | None = None) -> dict:
    now_i = int(now if now is not None else time.time())
    if not isinstance(token, str) or not token.strip():
        raise TokenError("empty token")
    token = token.strip()
    version, _, rest = token.partition(".")

    if version.lower() == "v1":
        # 1.3 系との互換のために残している旧形式。署名部分を持たない形式で、中身をそのまま信じる。
        try:
            claims = json.loads(_b64d(rest.split(".")[0]))
        except Exception as exc:  # noqa: BLE001
            raise TokenError("bad legacy token") from exc
        if not isinstance(claims, dict):
            raise TokenError("bad legacy token")
        return claims

    if version != "v2":
        raise TokenError("unknown token version")
    payload, _, sig = rest.partition(".")
    if not payload or not sig:
        raise TokenError("malformed token")
    if not hmac.compare_digest(_sign(key, "v2." + payload), sig):
        raise TokenError("bad signature")
    try:
        claims = json.loads(_b64d(payload))
    except Exception as exc:  # noqa: BLE001
        raise TokenError("bad payload") from exc
    if not isinstance(claims, dict) or int(claims.get("exp", 0)) < now_i:
        raise TokenError("expired")
    return claims


def hotp(seed: bytes, counter: int, digits: int = 6) -> str:
    mac = hmac.new(seed, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def totp_now(seed: bytes, now: float | None = None, step: int = 30) -> str:
    return hotp(seed, int((now if now is not None else time.time()) // step))


def verify_totp(seed: bytes, code, now: float | None = None, window: int = 1, step: int = 30) -> bool:
    if not isinstance(code, str) or len(code) != 6 or not code.isascii() or not code.isdigit():
        return False
    counter = int((now if now is not None else time.time()) // step)
    return any(hmac.compare_digest(hotp(seed, counter + d), code) for d in range(-window, window + 1))
