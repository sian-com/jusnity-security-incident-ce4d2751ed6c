-- 教材用の架空データベース初期化スクリプト（solution：パスワードのハッシュ保管・要求本文を残さないログイン記録・二段階認証必須・追記専用の監査ログ）
-- 実在の人物・施設・事業者・認証情報は一切含まない

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- NOBYPASSRLS を付与しており、本番マルチテナント構成ではさらに PostgreSQL RLS（SET LOCAL app.facility_id 等）を併用できる
CREATE ROLE portal_app WITH LOGIN PASSWORD 'portal_app_demo_pass'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;

REVOKE ALL ON DATABASE demo_stay FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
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

-- 層2：パスワードは bcrypt（pgcrypto の crypt()、コスト10）ハッシュだけを保管する
-- 注意：本番システムでは DB クエリログ等への平文残存を防ぐため、アプリ層で Argon2id / bcrypt ハッシュ化・照合する構成を推奨
-- 層3：二段階認証は全アカウント必須（アプリ側でも mfa_enabled に関係なくコードを要求する）
CREATE TABLE facility_users (
    user_id INTEGER PRIMARY KEY,
    facility_id INTEGER NOT NULL REFERENCES facilities(facility_id),
    login_id TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL CHECK (password_hash LIKE '$2%' AND char_length(password_hash) = 60),
    display_name TEXT NOT NULL,
    role TEXT NOT NULL,
    mfa_enabled BOOLEAN NOT NULL DEFAULT TRUE CHECK (mfa_enabled),
    totp_secret TEXT NOT NULL
);

INSERT INTO facility_users (user_id, facility_id, login_id, password_hash, display_name, role, mfa_enabled, totp_secret) VALUES
    (1, 11, 'alpha_front', crypt('demo-pass-alpha-front', gen_salt('bf', 10)), 'フロント担当 架空A', 'front', TRUE, 'lab-totp-alpha-front-0001'),
    (2, 12, 'bravo_admin', crypt('demo-pass-bravo-admin', gen_salt('bf', 10)), '施設管理者 架空B', 'admin', TRUE, 'lab-totp-bravo-admin-0002'),
    (3, 13, 'charlie_admin', crypt('demo-pass-charlie-admin', gen_salt('bf', 10)), '施設管理者 架空C', 'admin', TRUE, 'lab-totp-charlie-admin-0003');

-- セッショントークンも DB には SHA-256 ハッシュのみ保管し、平文トークンの露出を防ぐ
CREATE TABLE staff_sessions (
    session_token_hash TEXT PRIMARY KEY CHECK (session_token_hash ~ '^[0-9a-f]{64}$'),
    user_id INTEGER NOT NULL REFERENCES facility_users(user_id),
    expires_at TIMESTAMPTZ NOT NULL
);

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

-- 層2：ログイン記録は「誰が・いつ・成否」だけ。要求本文の列そのものを持たない（過去分の本文も移行時に破棄した想定）
CREATE TABLE login_events (
    event_id SERIAL PRIMARY KEY,
    facility_id INTEGER REFERENCES facilities(facility_id),
    login_id TEXT NOT NULL,
    result TEXT NOT NULL CHECK (result IN ('success', 'failure')),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO login_events (facility_id, login_id, result, occurred_at) VALUES
    (11, 'alpha_front', 'success', '2026-09-01T09:00:00+09:00'),
    (12, 'bravo_admin', 'failure', '2026-09-02T08:59:00+09:00'),
    (12, 'bravo_admin', 'success', '2026-09-02T09:00:00+09:00'),
    (13, 'charlie_admin', 'success', '2026-09-03T09:00:00+09:00');

-- 層4：監査ログ（値の種類を固定し、アプリからは追記のみ）
CREATE TABLE access_audit_logs (
    log_id SERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor_user_id INTEGER,
    actor_facility_id INTEGER,
    action TEXT NOT NULL CHECK (action IN ('login', 'logout', 'me', 'reservation_export', 'login_events_view')),
    target_ref TEXT NOT NULL CHECK (char_length(target_ref) BETWEEN 1 AND 80),
    decision TEXT NOT NULL CHECK (decision IN (
        'allowed', 'denied_unauthenticated', 'denied_forbidden',
        'denied_invalid_credentials', 'denied_mfa_required', 'denied_mfa_invalid')),
    row_count INTEGER NOT NULL DEFAULT 0 CHECK (row_count >= 0)
);

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;

GRANT SELECT ON facilities, reservations TO portal_app;
GRANT SELECT (user_id, facility_id, login_id, password_hash, display_name, role, mfa_enabled, totp_secret) ON facility_users TO portal_app;
GRANT SELECT, INSERT, DELETE ON staff_sessions TO portal_app;
GRANT SELECT (event_id, facility_id, login_id, result, occurred_at), INSERT (facility_id, login_id, result) ON login_events TO portal_app;
GRANT USAGE ON SEQUENCE login_events_event_id_seq TO portal_app;
GRANT INSERT (actor_user_id, actor_facility_id, action, target_ref, decision, row_count) ON access_audit_logs TO portal_app;
GRANT USAGE ON SEQUENCE access_audit_logs_log_id_seq TO portal_app;
