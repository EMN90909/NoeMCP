-- NoeMCP v1 Supabase schema for authenticated MCP tunnels & rate-limited proxying
begin;

create schema if not exists noemcp;
revoke all on schema noemcp from public, anon, authenticated;
grant usage on schema noemcp to service_role;

create table if not exists noemcp.users (
  id uuid primary key default gen_random_uuid(),
  supabase_user_id uuid not null unique references auth.users(id) on delete cascade,
  email text,
  created_at timestamptz not null default now(),
  last_seen_at timestamptz not null default now()
);

create table if not exists noemcp.tunnels (
  id uuid primary key default gen_random_uuid(),
  token_id text not null unique check (length(token_id) = 32),
  user_id uuid not null references noemcp.users(id) on delete cascade,
  provider text not null default 'noqeri' check (provider in ('noqeri', 'custom')),
  domain text not null default 'mcp.noqeri.noethric.xyz',
  endpoint_url text not null,
  ttl_seconds integer not null default 7200 check (ttl_seconds between 60 and 7200),
  rate_limit_rpm integer not null default 60 check (rate_limit_rpm between 1 and 60),
  max_concurrent integer not null default 4 check (max_concurrent between 1 and 32),
  max_request_bytes integer not null default 262144 check (max_request_bytes between 1024 and 262144),
  state text not null default 'active' check (state in ('active', 'expired', 'killed')),
  last_active_at timestamptz not null default now(),
  expires_at timestamptz not null default (now() + interval '2 hours'),
  created_at timestamptz not null default now()
);

create index if not exists noemcp_tunnels_active_idx
  on noemcp.tunnels(token_id)
  where state = 'active';

create table if not exists noemcp.audit_events (
  id bigint generated always as identity primary key,
  user_id uuid references noemcp.users(id) on delete set null,
  tunnel_id uuid references noemcp.tunnels(id) on delete set null,
  event text not null check (length(event) between 1 and 120),
  metadata jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

alter table noemcp.users enable row level security;
alter table noemcp.tunnels enable row level security;
alter table noemcp.audit_events enable row level security;

revoke all on all tables in schema noemcp from public, anon, authenticated;
grant select, insert, update, delete on all tables in schema noemcp to service_role;

commit;
