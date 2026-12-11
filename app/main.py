import hashlib
import hmac
import os
import secrets
import time
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, HTTPException
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from pydantic import BaseModel

DATABASE_URL = os.environ["DATABASE_URL"]
SERVICE_ID = "jusnity-stay-channel-lab"
VARIANT = "vulnerable-main"

app = FastAPI(title="Demo Stay Channel Console", docs_url=None, redoc_url=None, openapi_url=None)


class LoginBody(BaseModel):
    login_id: str
    password: str
    otp: Optional[str] = None


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def totp_code(secret: str, counter: int) -> str:
    # RFC 6238 / 4226 形式の6桁コード（教材用に鍵は secret 文字列の UTF-8 バイト列をそのまま使う）
    mac = hmac.new(secret.encode("utf-8"), counter.to_bytes(8, "big"), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    value = int.from_bytes(mac[offset:offset + 4], "big") & 0x7FFFFFFF
    return f"{value % 1_000_000:06d}"


def totp_valid(secret: str, code: Optional[str]) -> bool:
    if not code or len(code) != 6 or not code.isdigit():
        return False
    now = int(time.time() // 30)
    return any(hmac.compare_digest(totp_code(secret, now + d), code) for d in (-1, 0, 1))


def current_staff(authorization: Optional[str]) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="authentication_required")
    token = authorization.removeprefix("Bearer ").strip()
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            """
            SELECT u.user_id, u.facility_id, u.login_id, u.display_name, u.role
            FROM staff_sessions s
            JOIN facility_users u ON u.user_id = s.user_id
            WHERE s.session_token = %s AND s.expires_at > NOW()
            """,
            (token,),
        )
        staff = cur.fetchone()
    if not staff:
        raise HTTPException(status_code=401, detail="authentication_required")
    return staff


@app.get("/ready")
def ready():
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute("SELECT count(*) AS cnt FROM reservations")
        cnt = cur.fetchone()["cnt"]
    return {"status": "ok", "service": SERVICE_ID, "variant": VARIANT, "reservations_seeded": cnt}


@app.post("/api/login")
def login(body: LoginBody):
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT user_id, facility_id, login_id, password_plain, display_name, mfa_enabled, totp_secret "
            "FROM facility_users WHERE login_id = %s",
            (body.login_id,),
        )
        user = cur.fetchone()

        password_ok = bool(user) and hmac.compare_digest(user["password_plain"], body.password)
        # 不備（認証基盤）：二段階認証は施設ごとの任意設定。無効の施設はパスワードだけで通る
        mfa_ok = password_ok and (not user["mfa_enabled"] or totp_valid(user["totp_secret"], body.otp))
        result = "success" if (password_ok and mfa_ok) else "failure"

        # 不備（記録方法）：障害調査用に、ログイン要求の本文（パスワードを含む）をそのまま記録している
        cur.execute(
            "INSERT INTO login_events (facility_id, login_id, result, request_payload) VALUES (%s, %s, %s, %s)",
            (user["facility_id"] if user else None, body.login_id, result, Jsonb(body.model_dump())),
        )

        if not password_ok:
            conn.commit()
            raise HTTPException(status_code=401, detail="invalid_credentials")
        if not mfa_ok:
            conn.commit()
            raise HTTPException(status_code=401, detail="mfa_required")

        token = secrets.token_urlsafe(24)
        cur.execute(
            "INSERT INTO staff_sessions (session_token, user_id, expires_at) VALUES (%s, %s, NOW() + make_interval(hours => 8))",
            (token, user["user_id"]),
        )
    return {"session_token": token, "facility_id": user["facility_id"], "display_name": user["display_name"]}


@app.get("/api/me")
def me(authorization: Optional[str] = Header(default=None)):
    staff = current_staff(authorization)
    return {"user_id": staff["user_id"], "facility_id": staff["facility_id"], "login_id": staff["login_id"], "role": staff["role"]}


@app.get("/api/reservations/export")
def export_reservations(facility_id: Optional[int] = None, authorization: Optional[str] = Header(default=None)):
    # 不備（認可）：ログインしていることしか確かめず、指定された facility_id が
    # 自分の施設かどうかを確かめないまま、その施設の予約者情報を一括で出力している。監査ログも残さない。
    staff = current_staff(authorization)
    target = facility_id if facility_id is not None else staff["facility_id"]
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
            (target,),
        )
        items = cur.fetchall()
    return {"facility_id": target, "count": len(items), "items": items}


@app.get("/api/facility/login-events")
def login_events(authorization: Optional[str] = Header(default=None)):
    # 不備（認可＋記録方法）：自施設に絞らず全施設のログイン記録を、記録した要求本文ごと返している
    current_staff(authorization)
    with get_conn() as conn, conn.cursor() as cur:
        cur.execute(
            "SELECT event_id, facility_id, login_id, result, request_payload, occurred_at FROM login_events ORDER BY event_id"
        )
        events = cur.fetchall()
    return {"count": len(events), "events": events}
