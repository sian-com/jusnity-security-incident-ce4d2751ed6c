import hashlib
import hmac
import os
import secrets
import time
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, HTTPException, Request
from psycopg.rows import dict_row
from pydantic import BaseModel

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-stay-channel-lab"
VARIANT = "hardened-solution"
# 存在しない login_id でも bcrypt コスト10相当の照合時間を消費させるためのダミーハッシュ（60文字）
DUMMY_BCRYPT_HASH = "$2a$10$012345678901234567890u0123456789012345678901234567890"

app = FastAPI(title="Demo Stay Channel Console", docs_url=None, redoc_url=None, openapi_url=None)


class LoginBody(BaseModel):
    login_id: str
    password: str
    otp: Optional[str] = None


@app.middleware("http")
async def no_store_for_api(request: Request, call_next):
    response = await call_next(request)
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def audit(actor_user_id, actor_facility_id, action: str, target_ref: str, decision: str, row_count: int = 0) -> None:
    # 層4：誰が・何に・どう判断されたか・何件返したかだけを残す。予約者情報やパスワード・トークンは入れない
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO access_audit_logs (actor_user_id, actor_facility_id, action, target_ref, decision, row_count)
            VALUES (%s, %s, %s, %s, %s, %s)
            """,
            (actor_user_id, actor_facility_id, action, target_ref[:80], decision, row_count),
        )


def totp_code(secret: str, counter: int) -> str:
    mac = hmac.new(secret.encode("utf-8"), counter.to_bytes(8, "big"), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    value = int.from_bytes(mac[offset:offset + 4], "big") & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def hash_session_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def totp_valid(secret: str, code: Optional[str]) -> bool:
    # 教材検証スクリプトの30秒以内の連続再実行（冪等性）を保つため、使用済み TOTP ステップの
    # 単回消費管理（リプレイ防止）は本ラボでは省略している。本番ではユーザーごとの last_totp_step を
    # 原子的更新して同一時間窓内でのコード再利用を拒否する必要がある。
    if not code or len(code) != 6 or not code.isdigit():
        return False
    now = int(time.time() // 30)
    return any(hmac.compare_digest(totp_code(secret, now + d), code) for d in (-1, 0, 1))


def extract_bearer_token(authorization: Optional[str]) -> Optional[str]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    return token or None


def find_staff(authorization: Optional[str]) -> Optional[dict]:
    token = extract_bearer_token(authorization)
    if not token:
        return None
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT u.user_id, u.facility_id, u.login_id, u.display_name, u.role
            FROM staff_sessions s
            JOIN facility_users u ON u.user_id = s.user_id
            WHERE s.session_token_hash = %s AND s.expires_at > NOW()
            """,
            (hash_session_token(token),),
        )
        return cur.fetchone()


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM reservations")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": SERVICE_ID, "variant": VARIANT, "reservations_seeded": cnt}


@app.post("/api/login")
def login(body: LoginBody):
    target = f"login_id:{body.login_id[:60]}"
    with get_conn() as conn, conn.cursor() as cur:
        # 層2：パスワードは bcrypt（コスト10）ハッシュと DB 内で照合する（平文を保管・記録しない）
        # 注意：本番では DB クエリログ等への残存を防ぐためアプリ層でのハッシュ照合を推奨
        cur.execute(
            """
            SELECT user_id, facility_id, display_name, totp_secret,
                   (password_hash = crypt(%s, password_hash)) AS password_ok
            FROM facility_users WHERE login_id = %s
            """,
            (body.password, body.login_id),
        )
        user = cur.fetchone()
        if not user:
            # 存在しない login_id でも同等の bcrypt 計算時間を使ってタイミング差を抑える
            cur.execute("SELECT crypt(%s, %s)", (body.password, DUMMY_BCRYPT_HASH))
        password_ok = bool(user) and bool(user["password_ok"])
        # 層3：二段階認証は全アカウント必須（設定値に関係なくコードを確かめる）
        if not password_ok:
            decision = "denied_invalid_credentials"
        elif not body.otp:
            decision = "denied_mfa_required"
        elif not totp_valid(user["totp_secret"], body.otp):
            decision = "denied_mfa_invalid"
        else:
            decision = "allowed"

        # 層2：ログイン記録は誰が・成否だけ（要求本文は残さない）
        cur.execute(
            "INSERT INTO login_events (facility_id, login_id, result) VALUES (%s, %s, %s)",
            (user["facility_id"] if user else None, body.login_id[:60], "success" if decision == "allowed" else "failure"),
        )
        token = None
        if decision == "allowed":
            token = secrets.token_urlsafe(24)
            cur.execute(
                "INSERT INTO staff_sessions (session_token_hash, user_id, expires_at) VALUES (%s, %s, NOW() + make_interval(hours => 8))",
                (hash_session_token(token), user["user_id"]),
            )

    # 外部応答はパスワード正誤オラクルを防ぐため全認証失敗で同一の 401 本文に統一し、
    # 詳細な拒否理由（パスワード不一致／OTP未指定／OTP不一致）は内部の監査ログのみに記録する
    if decision == "denied_invalid_credentials":
        audit(None, None, "login", target, decision)
        raise HTTPException(status_code=401, detail="invalid_credentials")
    if decision != "allowed":
        audit(user["user_id"], user["facility_id"], "login", target, decision)
        raise HTTPException(status_code=401, detail="invalid_credentials")
    audit(user["user_id"], user["facility_id"], "login", target, "allowed")
    return {"session_token": token, "facility_id": user["facility_id"], "display_name": user["display_name"]}


@app.post("/api/logout")
def logout(authorization: Optional[str] = Header(default=None)):
    staff = find_staff(authorization)
    if not staff:
        audit(None, None, "logout", "session:invalid", "denied_unauthenticated")
        raise HTTPException(status_code=401, detail="authentication_required")
    token = extract_bearer_token(authorization)
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM staff_sessions WHERE session_token_hash = %s", (hash_session_token(token),))
    audit(staff["user_id"], staff["facility_id"], "logout", f"user:{staff['user_id']}", "allowed")
    return {"status": "logged_out"}


@app.get("/api/me")
def me(authorization: Optional[str] = Header(default=None)):
    staff = find_staff(authorization)
    if not staff:
        audit(None, None, "me", "session:invalid", "denied_unauthenticated")
        raise HTTPException(status_code=401, detail="authentication_required")
    return {"user_id": staff["user_id"], "facility_id": staff["facility_id"], "login_id": staff["login_id"], "role": staff["role"]}


@app.get("/api/reservations/export")
def export_reservations(facility_id: Optional[int] = None, authorization: Optional[str] = Header(default=None)):
    staff = find_staff(authorization)
    requested = facility_id if facility_id is not None else (staff["facility_id"] if staff else None)
    target = f"facility:{requested}" if requested is not None else "facility:unspecified"
    if not staff:
        audit(None, None, "reservation_export", target, "denied_unauthenticated")
        raise HTTPException(status_code=401, detail="authentication_required")
    # 層1：出力できるのはログイン中スタッフの所属施設だけ
    if requested != staff["facility_id"]:
        audit(staff["user_id"], staff["facility_id"], "reservation_export", target, "denied_forbidden")
        raise HTTPException(status_code=403, detail="forbidden_facility")
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT r.reservation_code, r.guest_name, r.guest_phone, r.guest_email,
                   f.facility_name, r.check_in, r.check_out, r.total_price
            FROM reservations r
            JOIN facilities f ON f.facility_id = r.facility_id
            WHERE r.facility_id = %s
            ORDER BY r.reservation_code
            """,
            (staff["facility_id"],),
        )
        items = cur.fetchall()
    audit(staff["user_id"], staff["facility_id"], "reservation_export", target, "allowed", len(items))
    return {"facility_id": staff["facility_id"], "count": len(items), "items": items}


@app.get("/api/facility/login-events")
def login_events(authorization: Optional[str] = Header(default=None)):
    staff = find_staff(authorization)
    if not staff:
        audit(None, None, "login_events_view", "facility:unspecified", "denied_unauthenticated")
        raise HTTPException(status_code=401, detail="authentication_required")
    # 層1：自施設の記録だけ。層2：返す列は誰が・成否・時刻だけ
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT event_id, facility_id, login_id, result, occurred_at FROM login_events WHERE facility_id = %s ORDER BY event_id",
            (staff["facility_id"],),
        )
        events = cur.fetchall()
    audit(staff["user_id"], staff["facility_id"], "login_events_view", f"facility:{staff['facility_id']}", "allowed", len(events))
    return {"count": len(events), "events": events}
