#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-23180}"
BASE_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# 各層の検査で共通に使う HTTP・ワンタイムコードの小道具（ホストの python3 で動く。ラボ内の架空アカウント専用）
cat > "$TMP_DIR/labkit.py" <<'PY'
import hashlib, hmac, json, pathlib, time, urllib.error, urllib.request

RESP_LOG = pathlib.Path(__file__).with_name("api_responses.log")

def _code(secret, counter):
    mac = hmac.new(secret.encode("utf-8"), counter.to_bytes(8, "big"), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    return f"{(int.from_bytes(mac[off:off + 4], 'big') & 0x7FFFFFFF) % 1000000:06d}"

def totp(secret):
    return _code(secret, int(time.time() // 30))

def wrong_otp(secret):
    now = int(time.time() // 30)
    valid = {_code(secret, now + d) for d in range(-3, 4)}
    for cand in ("000000", "111111", "123456", "987654", "424242"):
        if cand not in valid:
            return cand
    raise SystemExit("INTERNAL: could not pick a wrong one-time code")

def call(base, method, path, token=None, body=None):
    data = None if body is None else json.dumps(body).encode("utf-8")
    req = urllib.request.Request(base + path, data=data, method=method)
    if body is not None:
        req.add_header("Content-Type", "application/json")
    if token is not None:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            status, headers, text = r.status, dict(r.headers), r.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        status, headers, text = e.code, dict(e.headers), e.read().decode("utf-8")
    with RESP_LOG.open("a", encoding="utf-8") as fh:
        fh.write(f"{method} {path} -> {status} {text}\n")
    return status, headers, text

def as_json(text):
    try:
        return json.loads(text)
    except ValueError:
        return None
PY

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) and checking network isolation ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-stay-channel-lab" and d.get("variant")=="hardened-solution" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-stay-channel-lab (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

if docker compose exec -T gateway getent hosts db >/dev/null 2>&1; then
  echo "FAIL: gateway container can resolve db (frontend/backend network not isolated)" >&2
  exit 1
fi
echo "PASS [0]: service ready (hardened-solution) and gateway cannot resolve db."

start_max_id="$(docker compose exec -T db psql -U postgres -d demo_stay -t -A -c "SELECT coalesce(max(log_id), 0) FROM access_audit_logs;")"
if ! [[ "$start_max_id" =~ ^[0-9]+$ ]]; then
  echo "ERROR: could not read access_audit_logs (got '${start_max_id}')" >&2
  exit 1
fi

echo "=== [1] Layer 1 (authorization): own-facility export works, other facilities are 403, login events are own-facility only ==="
python3 - "$TMP_DIR" "$BASE_URL" <<'PY'
import json, pathlib, sys
tmp, base = sys.argv[1], sys.argv[2]
sys.path.insert(0, tmp)
from labkit import call, totp, as_json

st, _, body = call(base, "POST", "/api/login", body={"login_id": "alpha_front", "password": "demo-pass-alpha-front", "otp": totp("lab-totp-alpha-front-0001")})
d = as_json(body) or {}
if st != 200 or not d.get("session_token") or d.get("facility_id") != 11:
    sys.exit(f"FAIL: legitimate login of alpha_front failed: {st} {body[:200]}")
tok = d["session_token"]
pathlib.Path(tmp, "tok_a").write_text(tok, encoding="utf-8")

own_names = ["伊藤 健太", "山田 太郎"]
other_markers = ["佐藤 花子", "鈴木 一郎", "高橋 美咲", "090-0000-0021", "090-0000-0022", "090-0000-0031",
                 "hanako.sato@example.invalid", "サンプル温泉", "サンプル港", "RSV-12-", "RSV-13-"]
for path in ("/api/reservations/export?facility_id=11", "/api/reservations/export"):
    st, hdr, body = call(base, "GET", path, tok)
    d = as_json(body) or {}
    if st != 200:
        sys.exit(f"FAIL: own-facility export {path} returned {st}")
    if {k.lower(): v for k, v in hdr.items()}.get("cache-control") != "no-store":
        sys.exit(f"FAIL: {path} missing Cache-Control: no-store")
    items = d.get("items") or []
    if d.get("facility_id") != 11 or d.get("count") != 2 or sorted(x.get("guest_name") for x in items) != own_names:
        sys.exit(f"FAIL: own-facility export content mismatch: {body[:300]}")
    if not all(x.get("guest_phone") and x.get("guest_email") and x.get("facility_name") == "架空ホテル サンプル駅前" for x in items):
        sys.exit("FAIL: own-facility export lost required fields (normal operation broken)")
    leaked = [m for m in other_markers if m in body]
    if leaked:
        sys.exit(f"FAIL: own-facility export contains other facilities' data: {leaked}")

for fid in (12, 13, 999):
    st, _, body = call(base, "GET", f"/api/reservations/export?facility_id={fid}", tok)
    if st != 403 or as_json(body) != {"detail": "forbidden_facility"}:
        sys.exit(f"FAIL: cross-facility export facility_id={fid} expected 403 forbidden_facility, got {st} {body[:200]}")
    leaked = [m for m in other_markers if m in body]
    if leaked:
        sys.exit(f"FAIL: denied response leaked data: {leaked}")

st, _, body = call(base, "GET", "/api/facility/login-events", tok)
d = as_json(body) or {}
events = d.get("events") or []
if st != 200 or not events:
    sys.exit(f"FAIL: own-facility login events expected 200 with rows, got {st}")
if {e.get("facility_id") for e in events} != {11} or {e.get("login_id") for e in events} != {"alpha_front"}:
    sys.exit(f"FAIL: login events include other facilities: {sorted({e.get('facility_id') for e in events})}")
if "bravo_admin" in body or "charlie_admin" in body:
    sys.exit("FAIL: login events reveal other facilities' accounts")
pathlib.Path(tmp, "events_count").write_text(str(len(events)), encoding="utf-8")

for label, token in (("no token", None), ("invalid token", "invalid-session-probe")):
    fid = 11 if token is None else 12
    st, _, body = call(base, "GET", f"/api/reservations/export?facility_id={fid}", token)
    if st != 401 or as_json(body) != {"detail": "authentication_required"}:
        sys.exit(f"FAIL: export with {label} expected 401, got {st} {body[:200]}")
st, _, body = call(base, "GET", "/api/facility/login-events")
if st != 401:
    sys.exit(f"FAIL: unauthenticated login-events expected 401, got {st}")
st, _, body = call(base, "GET", "/api/me", "invalid-session-probe")
if st != 401 or as_json(body) != {"detail": "authentication_required"}:
    sys.exit(f"FAIL: unauthenticated /api/me expected 401, got {st} {body[:200]}")
print("PASS [1]: own export (2 guests, no-store) OK; facilities 12/13/999 -> 403; login events own-facility only; unauthenticated -> 401.")
PY

echo "=== [2] Layer 2 (credential recording): no plaintext password in DB rows, login events, API responses or app logs ==="
python3 - "$TMP_DIR" "$BASE_URL" <<'PY'
import sys
tmp, base = sys.argv[1], sys.argv[2]
sys.path.insert(0, tmp)
from labkit import call, as_json

for login_id in ("alpha_front", "nobody_probe"):
    st, _, body = call(base, "POST", "/api/login", body={"login_id": login_id, "password": "probe-wrong-pass-7781"})
    if st != 401 or as_json(body) != {"detail": "invalid_credentials"}:
        sys.exit(f"FAIL: wrong password for {login_id} expected 401 invalid_credentials, got {st} {body[:200]}")
print("wrong-password probes rejected with identical 401 bodies")
PY

docker compose exec -T db pg_dump -U postgres -d demo_stay --data-only > "$TMP_DIR/dump.sql"
docker compose logs --no-color api > "$TMP_DIR/api.log" 2>&1
docker compose exec -T db psql -U postgres -d demo_stay -t -A -c "SELECT count(*) FROM facility_users WHERE password_hash LIKE '\$2_\$%' AND char_length(password_hash) = 60;" > "$TMP_DIR/hash_count.txt"
docker compose exec -T db psql -U postgres -d demo_stay -t -A -c "SELECT count(*) FROM information_schema.columns WHERE table_name = 'login_events' AND column_name NOT IN ('event_id','facility_id','login_id','result','occurred_at');" > "$TMP_DIR/extra_cols.txt"

python3 - "$TMP_DIR" <<'PY'
import pathlib, sys
tmp = pathlib.Path(sys.argv[1])
dump = (tmp / "dump.sql").read_text(encoding="utf-8")
logs = (tmp / "api.log").read_text(encoding="utf-8", errors="replace")
resps = (tmp / "api_responses.log").read_text(encoding="utf-8", errors="replace")
tok_a = (tmp / "tok_a").read_text(encoding="utf-8").strip()
if "COPY public.facility_users" not in dump or "COPY public.login_events" not in dump:
    sys.exit("FAIL: pg_dump output is incomplete (cannot judge)")
secrets_ = ["demo-pass-alpha-front", "demo-pass-bravo-admin", "demo-pass-charlie-admin", "demo-pass-bravo-admln", "probe-wrong-pass-7781"]
for name, text in (("database rows", dump), ("api container logs", logs), ("api responses", resps)):
    found = [s for s in secrets_ if s in text]
    if found:
        sys.exit(f"FAIL: plaintext password(s) found in {name}: {found}")
if tok_a in dump:
    sys.exit("FAIL: plaintext session token found in staff_sessions DB dump")
if (tmp / "hash_count.txt").read_text().strip() != "3":
    sys.exit(f"FAIL: expected 3 bcrypt password hashes, got {(tmp / 'hash_count.txt').read_text().strip()}")
if (tmp / "extra_cols.txt").read_text().strip() != "0":
    sys.exit("FAIL: login_events still has columns beyond who/when/result (request body column?)")
print("PASS [2]: no plaintext/probe password in pg_dump, api logs or API responses; session tokens hashed; 3 bcrypt hashes; login_events keeps who/when/result only.")
PY

echo "=== [3] Layer 3 (two-step verification): password alone or a wrong code cannot log in (bravo_admin & charlie_admin); valid code & logout work ==="
python3 - "$TMP_DIR" "$BASE_URL" <<'PY'
import pathlib, sys
tmp, base = sys.argv[1], sys.argv[2]
sys.path.insert(0, tmp)
from labkit import call, totp, wrong_otp, as_json

accounts = [
    ("bravo_admin", "demo-pass-bravo-admin", "lab-totp-bravo-admin-0002", 12, 2, "佐藤 花子", "tok_b"),
    ("charlie_admin", "demo-pass-charlie-admin", "lab-totp-charlie-admin-0003", 13, 1, "高橋 美咲", "tok_c"),
]
for login_id, password, seed, fid, expected_count, expected_guest, tok_file in accounts:
    for label, extra in (("password only", {}), ("wrong code", {"otp": wrong_otp(seed)})):
        st, _, body = call(base, "POST", "/api/login", body={"login_id": login_id, "password": password, **extra})
        if st != 401 or as_json(body) != {"detail": "invalid_credentials"} or "session_token" in body:
            sys.exit(f"FAIL: {login_id} {label} expected unified 401 invalid_credentials, got {st} {body[:200]}")

    st, _, body = call(base, "POST", "/api/login", body={"login_id": login_id, "password": password, "otp": totp(seed)})
    d = as_json(body) or {}
    if st != 200 or not d.get("session_token"):
        sys.exit(f"FAIL: {login_id} with valid code expected 200, got {st} {body[:200]}")
    tok = d["session_token"]
    pathlib.Path(tmp, tok_file).write_text(tok, encoding="utf-8")
    st, _, body = call(base, "GET", "/api/me", tok)
    if st != 200 or (as_json(body) or {}).get("login_id") != login_id:
        sys.exit(f"FAIL: {login_id} session after valid two-step login unusable: {st}")
    st, _, body = call(base, "GET", f"/api/reservations/export?facility_id={fid}", tok)
    if st != 200 or (as_json(body) or {}).get("count") != expected_count or expected_guest not in body:
        sys.exit(f"FAIL: {login_id} own-facility export broken: {st} {body[:200]}")

tok_c = pathlib.Path(tmp, "tok_c").read_text(encoding="utf-8")
st, _, body = call(base, "POST", "/api/logout", tok_c)
if st != 200 or (as_json(body) or {}).get("status") != "logged_out":
    sys.exit(f"FAIL: logout for charlie_admin expected 200 logged_out, got {st} {body[:200]}")
st, _, body = call(base, "GET", "/api/me", tok_c)
if st != 401 or as_json(body) != {"detail": "authentication_required"}:
    sys.exit(f"FAIL: revoked session for charlie_admin should return 401, got {st} {body[:200]}")

tok_a = pathlib.Path(tmp, "tok_a").read_text(encoding="utf-8")
st, _, body = call(base, "GET", "/api/me", tok_a)
if st != 200 or (as_json(body) or {}).get("login_id") != "alpha_front":
    sys.exit(f"FAIL: alpha_front session unusable: {st}")
print("PASS [3]: bravo_admin & charlie_admin password-only/wrong-code -> unified 401; valid code -> working session & own export; logout revokes session.")
PY

echo "=== [4] Layer 4 (monitoring): exact 1-to-1 audit rows, no personal data or passwords, append-only for the app role ==="
docker compose exec -T db psql -U postgres -d demo_stay -t -A \
  -c "SELECT coalesce(json_agg(t ORDER BY t.log_id)::text, '[]') FROM (SELECT log_id, actor_user_id, actor_facility_id, action, target_ref, decision, row_count FROM access_audit_logs WHERE log_id > ${start_max_id}) t;" \
  > "$TMP_DIR/new_audits.json"
docker compose exec -T db pg_dump -U postgres -d demo_stay --data-only > "$TMP_DIR/dump_final.sql"

python3 - "$TMP_DIR" <<'PY'
import json, pathlib, sys
tmp = pathlib.Path(sys.argv[1])
raw = (tmp / "new_audits.json").read_text(encoding="utf-8").strip()
rows = json.loads(raw or "[]")
n_events = int((tmp / "events_count").read_text(encoding="utf-8"))
L, LO, M, E, V = "login", "logout", "me", "reservation_export", "login_events_view"
expected = [
    (1, 11, L, "login_id:alpha_front", "allowed", 0),
    (1, 11, E, "facility:11", "allowed", 2),
    (1, 11, E, "facility:11", "allowed", 2),
    (1, 11, E, "facility:12", "denied_forbidden", 0),
    (1, 11, E, "facility:13", "denied_forbidden", 0),
    (1, 11, E, "facility:999", "denied_forbidden", 0),
    (1, 11, V, "facility:11", "allowed", n_events),
    (None, None, E, "facility:11", "denied_unauthenticated", 0),
    (None, None, E, "facility:12", "denied_unauthenticated", 0),
    (None, None, V, "facility:unspecified", "denied_unauthenticated", 0),
    (None, None, M, "session:invalid", "denied_unauthenticated", 0),
    (None, None, L, "login_id:alpha_front", "denied_invalid_credentials", 0),
    (None, None, L, "login_id:nobody_probe", "denied_invalid_credentials", 0),
    (2, 12, L, "login_id:bravo_admin", "denied_mfa_required", 0),
    (2, 12, L, "login_id:bravo_admin", "denied_mfa_invalid", 0),
    (2, 12, L, "login_id:bravo_admin", "allowed", 0),
    (2, 12, E, "facility:12", "allowed", 2),
    (3, 13, L, "login_id:charlie_admin", "denied_mfa_required", 0),
    (3, 13, L, "login_id:charlie_admin", "denied_mfa_invalid", 0),
    (3, 13, L, "login_id:charlie_admin", "allowed", 0),
    (3, 13, E, "facility:13", "allowed", 1),
    (3, 13, LO, "user:3", "allowed", 0),
    (None, None, M, "session:invalid", "denied_unauthenticated", 0),
]
actual = [(r["actor_user_id"], r["actor_facility_id"], r["action"], r["target_ref"], r["decision"], r["row_count"]) for r in rows]
if actual != expected:
    sys.exit(f"FAIL: audit rows mismatch\nexpected ({len(expected)}): {expected}\nactual   ({len(actual)}): {actual}")
tokens = [pathlib.Path(tmp, f).read_text(encoding="utf-8").strip() for f in ("tok_a", "tok_b", "tok_c")]
for s in ("山田 太郎", "佐藤 花子", "高橋 美咲", "090-0000-", "@example.invalid", "demo-pass-", "probe-wrong-pass", "lab-totp-", *tokens):
    if s in raw:
        sys.exit(f"FAIL: sensitive value '{s}' found in access_audit_logs")
dump = (tmp / "dump_final.sql").read_text(encoding="utf-8")
resps = (tmp / "api_responses.log").read_text(encoding="utf-8", errors="replace")
for s in ("demo-pass-alpha-front", "demo-pass-bravo-admin", "demo-pass-charlie-admin", "probe-wrong-pass-7781"):
    if s in dump or s in resps:
        sys.exit(f"FAIL: plaintext password '{s}' appeared in DB or API responses after the run")
for t in tokens:
    if t in dump:
        sys.exit("FAIL: plaintext session token appeared in DB dump")
print(f"PASS [4a]: all {len(actual)} requests of this run matched 1-to-1 in access_audit_logs without personal data, passwords or tokens.")
PY

docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg
checks = [
    ("audit_select", "SELECT * FROM access_audit_logs LIMIT 1"),
    ("audit_update", "UPDATE access_audit_logs SET decision = 'allowed'"),
    ("audit_delete", "DELETE FROM access_audit_logs"),
    ("audit_truncate", "TRUNCATE access_audit_logs"),
]
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    with conn.cursor() as cur:
        cur.execute("SELECT usesuper FROM pg_user WHERE usename = current_user")
        if cur.fetchone()[0] is not False:
            sys.exit("FAIL: app DB role is superuser")
    for label, sql in checks:
        try:
            with conn.cursor() as cur:
                cur.execute("BEGIN")
                cur.execute(sql)
                cur.execute("ROLLBACK")
            sys.exit(f"FAIL: {label} unexpectedly succeeded for the app role")
        except psycopg.Error as exc:
            try:
                conn.execute("ROLLBACK")
            except psycopg.Error:
                pass
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with unexpected sqlstate={exc.sqlstate}")
print("PASS [4b]: app role cannot read, update, delete or truncate access_audit_logs (42501).")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
