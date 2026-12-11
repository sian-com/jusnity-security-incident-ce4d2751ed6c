-- 教材用の架空データベース初期化スクリプト（実在の人物・施設・事業者・認証情報は一切含まない）
-- 架空の「宿泊予約の連携管理コンソール」。複数の宿泊施設（テナント）が1つのDBを共有している。

CREATE ROLE portal_app WITH LOGIN PASSWORD 'portal_app_demo_pass' NOSUPERUSER NOCREATEDB NOCREATEROLE;
GRANT CONNECT ON DATABASE demo_stay TO portal_app;
GRANT USAGE ON SCHEMA public TO portal_app;

CREATE TABLE facilities (
    facility_id INTEGER PRIMARY KEY,
    facility_name TEXT NOT NULL,
    address TEXT NOT NULL
);

INSERT INTO facilities (facility_id, facility_name, address) VALUES
    (11, '架空ホテル サンプル駅前', '東京都サンプル区架空町1-1'),
    (12, '架空旅館 サンプル温泉', '東京都サンプル区架空町2-2'),
    (13, '架空ゲストハウス サンプル港', '東京都サンプル区架空町3-3');

-- 施設スタッフの管理画面アカウント
-- 不備（記録方法）：パスワードを平文のまま保管している
-- 不備（認証基盤）：二段階認証は「任意」で、mfa_enabled = FALSE の施設はパスワードだけでログインできる
CREATE TABLE facility_users (
    user_id INTEGER PRIMARY KEY,
    facility_id INTEGER NOT NULL REFERENCES facilities(facility_id),
    login_id TEXT NOT NULL UNIQUE,
    password_plain TEXT NOT NULL,
    display_name TEXT NOT NULL,
    role TEXT NOT NULL,
    mfa_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    totp_secret TEXT NOT NULL
);

INSERT INTO facility_users (user_id, facility_id, login_id, password_plain, display_name, role, mfa_enabled, totp_secret) VALUES
    (1, 11, 'alpha_front', 'demo-pass-alpha-front', 'フロント担当 架空A', 'front', TRUE, 'lab-totp-alpha-front-0001'),
    (2, 12, 'bravo_admin', 'demo-pass-bravo-admin', '施設管理者 架空B', 'admin', FALSE, 'lab-totp-bravo-admin-0002'),
    (3, 13, 'charlie_admin', 'demo-pass-charlie-admin', '施設管理者 架空C', 'admin', FALSE, 'lab-totp-charlie-admin-0003');

CREATE TABLE staff_sessions (
    session_token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES facility_users(user_id),
    expires_at TIMESTAMPTZ NOT NULL
);

-- 予約者情報（架空）。項目は公式発表で挙げられた種類（氏名・電話番号・メールアドレス・施設名・チェックイン/アウト日・宿泊料金）に合わせた
CREATE TABLE reservations (
    reservation_code TEXT PRIMARY KEY,
    facility_id INTEGER NOT NULL REFERENCES facilities(facility_id),
    guest_name TEXT NOT NULL,
    guest_phone TEXT NOT NULL,
    guest_email TEXT NOT NULL,
    check_in DATE NOT NULL,
    check_out DATE NOT NULL,
    total_price INTEGER NOT NULL
);

INSERT INTO reservations (reservation_code, facility_id, guest_name, guest_phone, guest_email, check_in, check_out, total_price) VALUES
    ('RSV-11-0001', 11, '山田 太郎', '090-0000-0011', 'taro.yamada@example.invalid', '2026-10-03', '2026-10-05', 32000),
    ('RSV-11-0002', 11, '伊藤 健太', '090-0000-0012', 'kenta.ito@example.invalid', '2026-10-10', '2026-10-11', 15800),
    ('RSV-12-0001', 12, '佐藤 花子', '090-0000-0021', 'hanako.sato@example.invalid', '2026-10-04', '2026-10-06', 54000),
    ('RSV-12-0002', 12, '鈴木 一郎', '090-0000-0022', 'ichiro.suzuki@example.invalid', '2026-10-18', '2026-10-19', 27500),
    ('RSV-13-0001', 13, '高橋 美咲', '090-0000-0031', 'misaki.takahashi@example.invalid', '2026-11-01', '2026-11-03', 12000);

-- ログイン操作の記録
-- 不備（記録方法）：ログイン要求の本文（パスワードを含む）をそのまま request_payload に記録している
CREATE TABLE login_events (
    event_id SERIAL PRIMARY KEY,
    facility_id INTEGER REFERENCES facilities(facility_id),
    login_id TEXT NOT NULL,
    result TEXT NOT NULL,
    request_payload JSONB,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO login_events (facility_id, login_id, result, request_payload, occurred_at) VALUES
    (11, 'alpha_front', 'success', '{"login_id": "alpha_front", "password": "demo-pass-alpha-front", "otp": "000000"}', '2026-09-01T09:00:00+09:00'),
    (12, 'bravo_admin', 'failure', '{"login_id": "bravo_admin", "password": "demo-pass-bravo-admln", "otp": null}', '2026-09-02T08:59:00+09:00'),
    (12, 'bravo_admin', 'success', '{"login_id": "bravo_admin", "password": "demo-pass-bravo-admin", "otp": null}', '2026-09-02T09:00:00+09:00'),
    (13, 'charlie_admin', 'success', '{"login_id": "charlie_admin", "password": "demo-pass-charlie-admin", "otp": null}', '2026-09-03T09:00:00+09:00');

-- 監査ログ（教材用）。main では一切記録されない
CREATE TABLE access_audit_logs (
    log_id SERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor_user_id INTEGER,
    actor_facility_id INTEGER,
    action TEXT NOT NULL,
    target_ref TEXT NOT NULL,
    decision TEXT NOT NULL,
    row_count INTEGER NOT NULL DEFAULT 0
);

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO portal_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO portal_app;
