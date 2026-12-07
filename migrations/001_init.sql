CREATE TABLE IF NOT EXISTS tunnels (id text PRIMARY KEY, owner_id text NOT NULL, mode text NOT NULL CHECK (mode IN ('sdk','custom')), token_hash bytea NOT NULL, created_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz NOT NULL, revoked_at timestamptz);
CREATE INDEX IF NOT EXISTS tunnels_owner_idx ON tunnels(owner_id);
CREATE TABLE IF NOT EXISTS device_grants (device_hash bytea PRIMARY KEY, user_code_hash bytea UNIQUE NOT NULL, owner_id text, expires_at timestamptz NOT NULL, consumed_at timestamptz);
CREATE TABLE IF NOT EXISTS audit_events (id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, owner_id text NOT NULL, tunnel_id text REFERENCES tunnels(id), event text NOT NULL, created_at timestamptz NOT NULL DEFAULT now());
