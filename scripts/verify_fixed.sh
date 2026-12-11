#!/usr/bin/env bash
# solution（多層修正済みの構成）で、4つの層の修正をそれぞれ別々に確かめる。
# どの層の修正を1つ戻しても、その層の検査が終了コード 1 で落ちるように作っている。正常な利用が壊れていないことも確かめる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-21720}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-component-portal-lab"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="'"${SERVICE_ID}"'" and d.get("variant")=="hardened-solution" and d.get("users_seeded")==3 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: ${SERVICE_ID} (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

# 検査で共通に使う関数（HTTP、トークンの組み立て、ワンタイムコード）
cat > "$TMP_DIR/labcheck.py" <<'PYLIB'
import base64, hashlib, hmac, json, struct, sys, time, urllib.error, urllib.request

BASE = sys.argv[1]
SEEDS = {"yamada": b"lab-mfa-seed-yamada", "sato": b"lab-mfa-seed-sato", "ops_admin": b"lab-mfa-seed-ops-admin"}
PASSWORDS = {"yamada": "demo-pass-yamada", "sato": "demo-pass-sato", "ops_admin": "demo-pass-ops-admin"}
OLD_KEY = b"lab-authkit-sample-signing-key"


def fail(msg):
    print("FAIL: " + msg, file=sys.stderr)
    sys.exit(1)


def request(method, path, token=None, body=None):
    headers = {}
    data = None
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            raw = r.read().decode("utf-8", "replace")
            status = r.status
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        status = e.code
    try:
        obj = json.loads(raw)
    except ValueError:
        obj = None
    return status, obj, raw


def b64(obj):
    return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).rstrip(b"=").decode()


def sign_v2(key, claims):
    head = "v2." + b64(claims)
    return head + "." + hmac.new(key, head.encode(), hashlib.sha256).hexdigest()


def hotp(seed, counter):
    mac = hmac.new(seed, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    return str((struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % 1000000).zfill(6)


def valid_otps(user):
    c = int(time.time() // 30)
    return {hotp(SEEDS[user], c + d) for d in (-2, -1, 0, 1, 2)}


def login(user, password=None, otp="__now__"):
    body = {"username": user, "password": PASSWORDS[user] if password is None else password}
    if otp == "__now__":
        body["otp"] = hotp(SEEDS[user], int(time.time() // 30))
    elif otp is not None:
        body["otp"] = otp
    return request("POST", "/api/login", body=body)


def login_ok(user):
    st, obj, _ = login(user)
    token = obj.get("token") if isinstance(obj, dict) else None
    if st != 200 or not token:
        fail(f"legitimate login with password + one-time code failed for {user} (status={st})")
    return token
PYLIB

echo "=== [1] Layer 1 (component): lab_authkit no longer accepts forged legacy tokens ==="
runtime_ver="$(docker compose exec -T portal python3 -c 'import lab_authkit; print(lab_authkit.__version__)')"
if [[ "$runtime_ver" != "1.4.3" ]]; then
  echo "FAIL: expected running lab_authkit 1.4.3, got '${runtime_ver}'" >&2
  exit 1
fi
bundled_out="$(docker compose exec -T portal python3 -m lab_inventory.match)"
python3 - "$BASE_URL" "$TMP_DIR" "$bundled_out" <<'PY'
import sys, time
sys.path.insert(0, sys.argv[2])
from labcheck import *
import json

bundled = json.loads(sys.argv[3].strip().splitlines()[-1])
if any(f.get("advisory_id") == "LAB-ADV-2026-0042" for f in bundled.get("findings", [])):
    fail("LAB-ADV-2026-0042 still matches the running lab_authkit")

now = int(time.time())
p = b64({"sub": "ops_admin", "iat": now, "exp": now + 600})
yamada = login_ok("yamada")
y_head, y_payload, y_sig = yamada.split(".")
forged = {
    "v1 unsigned": "v1." + p,
    "V1 uppercase": "V1." + p,
    "v1 with junk signature": "v1." + p + ".deadbeef",
    "v1 trailing dot": "v1." + p + ".",
    "v2 without signature": "v2." + p + ".",
    "v2 payload swapped": "v2." + p + "." + y_sig,
    "unknown version": "v3." + p + "." + y_sig,
}
for label, tok in forged.items():
    for path in ("/api/me", "/api/console/zones"):
        st, obj, raw = request("GET", path, token=tok)
        if st != 401 or "zone-alpha" in raw or "ops_admin" in raw:
            fail(f"forged token ({label}) on {path} expected 401, got {st}")

# 正常系：本物のトークンは使え、権限の区別も保たれている
st, me, _ = request("GET", "/api/me", token=yamada)
if st != 200 or me.get("username") != "yamada" or me.get("monthly_total_yen") != 48000:
    fail(f"legitimate yamada token should read /api/me (status={st})")
st, _, _ = request("GET", "/api/console/zones", token=yamada)
if st != 403:
    fail(f"customer yamada should get 403 on the console, got {st}")
admin = login_ok("ops_admin")
st, zones, _ = request("GET", "/api/console/zones", token=admin)
if st != 200 or len(zones.get("zones", [])) != 4:
    fail(f"legitimate ops_admin token should read the console (status={st})")
print(f"VERIFIED Layer 1: lab_authkit 1.4.3 rejected {len(forged)} forged token shapes on 2 endpoints; legitimate sessions and role checks still work.")
PY

echo "=== [2] Layer 2 (inventory): central SBOM covers every running component and matching is automated ==="
runtime_json="$(docker compose exec -T portal python3 -c 'import importlib, json, pathlib
out = {}
for p in sorted(pathlib.Path("/app/vendor").iterdir()):
    if (p / "__init__.py").is_file():
        m = importlib.import_module(p.name)
        out[p.name] = {"version": str(getattr(m, "__version__", "")), "type": str(getattr(m, "COMPONENT_TYPE", ""))}
print(json.dumps(out))')"
run_id="$(python3 -c 'import secrets; print(secrets.token_hex(4))')"
canary_feed="$(python3 - "$runtime_json" "$run_id" <<'PY'
import json, sys
rt = json.loads(sys.argv[1].strip().splitlines()[-1])
rid = sys.argv[2]
advs = []
for name, info in rt.items():
    advs.append({"id": f"CANARY-HIT-{rid}-{name}", "component": name, "affected_versions": [info["version"]]})
    advs.append({"id": f"CANARY-MISS-{rid}-{name}", "component": name, "affected_versions": ["0.0.0-canary"]})
advs.append({"id": f"CANARY-MISS-{rid}-ghost", "component": "lab_ghost_component", "affected_versions": ["1.0.0"]})
print(json.dumps({"advisories": advs}))
PY
)"
canary_out="$(docker compose exec -T portal python3 -m lab_inventory.match --feed-json "$canary_feed")"
stale_sbom='{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"lab_authkit","version":"1.4.2","properties":[{"name":"lab:component_type","value":"oss"}]}]}'
stale_out="$(docker compose exec -T portal python3 -m lab_inventory.match --sbom-json "$stale_sbom")"
dup_sbom='{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"type":"library","name":"lab_authkit","version":"1.4.2","properties":[{"name":"lab:component_type","value":"oss"}]},{"type":"library","name":"lab_authkit","version":"1.4.3","properties":[{"name":"lab:component_type","value":"oss"}]},{"type":"library","name":"lab_formkit","version":"2.0.1","properties":[{"name":"lab:component_type","value":"oss"}]},{"type":"library","name":"demo_billing_core","version":"3.1.0","properties":[{"name":"lab:component_type","value":"proprietary"}]}]}'
dup_out="$(docker compose exec -T portal python3 -m lab_inventory.match --sbom-json "$dup_sbom")"
python3 - "$runtime_json" "$canary_out" "$stale_out" "$dup_out" "$run_id" <<'PY'
import json, sys
rt = json.loads(sys.argv[1].strip().splitlines()[-1])
out = json.loads(sys.argv[2].strip().splitlines()[-1])
stale = json.loads(sys.argv[3].strip().splitlines()[-1])
dup = json.loads(sys.argv[4].strip().splitlines()[-1])
rid = sys.argv[5]

def fail(msg):
    print("FAIL: " + msg, file=sys.stderr)
    sys.exit(1)

if len(rt) < 3 or {"lab_authkit", "lab_formkit", "demo_billing_core"} - set(rt):
    fail(f"unexpected runtime component set {sorted(rt)}")
if not {"oss", "proprietary"} <= {v["type"] for v in rt.values()}:
    fail("runtime components should include both oss and proprietary types")
if out.get("drift") != []:
    fail(f"central SBOM drifts from running components: {out.get('drift')}")
inv = {(i.get("component"), i.get("version")) for i in out.get("inventory", [])}
for name, info in rt.items():
    if (name, info["version"]) not in inv:
        fail(f"inventory is missing running component {name} {info['version']}")
hit_ids = {f.get("advisory_id") for f in out.get("findings", [])}
want = {f"CANARY-HIT-{rid}-{n}" for n in rt}
if hit_ids != want:
    fail(f"matcher findings mismatch: missing={sorted(want - hit_ids)} unexpected={sorted(hit_ids - want)}")
kinds = {(d.get("component"), d.get("kind")) for d in stale.get("drift", [])}
if ("lab_authkit", "version_mismatch") not in kinds:
    fail(f"a stale SBOM (lab_authkit 1.4.2) should be reported as drift, got {stale.get('drift')}")
if ("lab_formkit", "missing_from_sbom") not in kinds:
    fail("components missing from a stale SBOM should be reported as drift")
dup_kinds = {(d.get("component"), d.get("kind")) for d in dup.get("drift", [])}
if ("lab_authkit", "duplicate_in_sbom") not in dup_kinds or ("lab_authkit", "version_mismatch") not in dup_kinds:
    fail(f"duplicate SBOM entries for lab_authkit should be reported as drift, got {dup.get('drift')}")
if not any(f.get("advisory_id") == "LAB-ADV-2026-0042" for f in dup.get("findings", [])):
    fail("duplicate SBOM containing vulnerable lab_authkit 1.4.2 should still trigger LAB-ADV-2026-0042")
print(f"VERIFIED Layer 2: {len(rt)} running components (oss+proprietary) are in the central SBOM; "
      f"{len(want)} canary advisories matched exactly, 0 false hits; stale and duplicate SBOM drift detected.")
PY

echo "=== [3] Layer 3 (MFA): one-time code is required at login ==="
python3 - "$BASE_URL" "$TMP_DIR" <<'PY'
import sys, time
sys.path.insert(0, sys.argv[2])
from labcheck import *

good = valid_otps("yamada")
wrong = next(str(n).zfill(6) for n in range(123456, 999999, 7919) if str(n).zfill(6) not in good)
yamada_now = hotp(SEEDS["yamada"], int(time.time() // 30))
fullwidth_now = yamada_now.translate(str.maketrans("0123456789", "０１２３４５６７８９"))
sato_code = hotp(SEEDS["sato"], int(time.time() // 30))
cases = {
    "otp missing": dict(otp=None),
    "otp empty": dict(otp=""),
    "otp wrong": dict(otp=wrong),
    "otp 5 digits": dict(otp="12345"),
    "otp with spaces": dict(otp=" " + yamada_now[:5]),
    "otp as number": dict(otp=int(yamada_now)),
    "otp full-width digits": dict(otp=fullwidth_now),
    "wrong password + valid otp": dict(password="demo-pass-wrong"),
}
if sato_code not in good:
    cases["otp of another user"] = dict(otp=sato_code)
for label, kw in cases.items():
    st, obj, raw = login("yamada", **kw)
    if st != 401 or (isinstance(obj, dict) and obj.get("token")) or "v2." in raw:
        fail(f"login ({label}) expected 401 without token, got {st}")
for user in ("yamada", "ops_admin"):
    tok = login_ok(user)
    st, me, _ = request("GET", "/api/me", token=tok)
    if st != 200 or me.get("username") != user:
        fail(f"session from password + one-time code should work for {user} (status={st})")
print(f"VERIFIED Layer 3: {len(cases)} login attempts without a valid one-time code were rejected with 401; password + code logins work.")
PY

echo "=== [4] Layer 4 (credentials): tokens signed with the old sample key are rejected ==="
python3 - "$BASE_URL" "$TMP_DIR" <<'PY'
import sys, time
sys.path.insert(0, sys.argv[2])
from labcheck import *

now = int(time.time())
old_tokens = {
    "ops_admin console": ("/api/console/zones", sign_v2(OLD_KEY, {"sub": "ops_admin", "iat": now, "exp": now + 600})),
    "yamada me": ("/api/me", sign_v2(OLD_KEY, {"sub": "yamada", "iat": now, "exp": now + 600})),
    "sato me (long exp)": ("/api/me", sign_v2(OLD_KEY, {"sub": "sato", "iat": now - 86400, "exp": now + 86400 * 365})),
    "ops_admin me": ("/api/me", sign_v2(OLD_KEY, {"sub": "ops_admin", "iat": now, "exp": now + 60})),
}
for label, (path, tok) in old_tokens.items():
    st, obj, raw = request("GET", path, token=tok)
    if st != 401 or "zone-alpha" in raw or "@example.invalid" in raw:
        fail(f"old-key token ({label}) expected 401, got {st}")
tok = login_ok("sato")
st, me, _ = request("GET", "/api/me", token=tok)
if st != 200 or me.get("username") != "sato":
    fail(f"freshly issued token should work after key rotation (status={st})")
print(f"VERIFIED Layer 4: {len(old_tokens)} tokens signed with the old sample key were rejected; freshly issued tokens work.")
PY

echo "ALL HARDENED SOLUTION CHECKS PASSED"
