-- CamPanel Supabase setup (v2, locked down). Safe to re-run.
-- Run in: Supabase Dashboard -> SQL Editor.
--
-- Model: the public anon key can NOT read or write any table directly.
-- Everything goes through SECURITY DEFINER functions that check a session token.
-- PINs stay in plain text in campanel_accounts (by design), but are only readable by the admin function.
-- Each account gets a secret channel_key; live camera signaling runs on a channel named with it,
-- so only signed-in devices of the same account can see or control that account's cameras.

-- ========== 1. Tables ==========
create table if not exists public.campanel_accounts (
  username   text primary key,
  pin        text not null,
  updated_at timestamptz default now()
);
alter table public.campanel_accounts add column if not exists channel_key text not null
  default (replace(gen_random_uuid()::text,'-','') || replace(gen_random_uuid()::text,'-',''));

create table if not exists public.campanel_sessions (
  session_id   text primary key,
  username     text,
  device_label text,
  last_seen    timestamptz default now()
);

create table if not exists public.campanel_logs (
  id           bigint generated always as identity primary key,
  username     text,
  event_text   text,
  device_label text,
  created_at   timestamptz default now()
);

create table if not exists public.campanel_tokens (
  token        text primary key,
  username     text not null references public.campanel_accounts(username) on delete cascade on update cascade,
  device_label text,
  created_at   timestamptz not null default now(),
  expires_at   timestamptz not null default (now() + interval '30 days')
);

create table if not exists public.campanel_login_attempts (
  id       bigint generated always as identity primary key,
  username text,
  at       timestamptz not null default now()
);
create index if not exists campanel_login_attempts_idx on public.campanel_login_attempts (username, at);

create table if not exists public.campanel_cameras (
  owner      text not null references public.campanel_accounts(username) on delete cascade on update cascade,
  cam_id     text not null,
  name       text not null,
  on_wall    boolean not null default true,
  last_seen  timestamptz default now(),
  created_at timestamptz not null default now(),
  primary key (owner, cam_id)
);

insert into public.campanel_accounts (username, pin) values ('admin', '1234') on conflict (username) do nothing;

-- ========== 2. Functions ==========
create or replace function public.campanel_uid(p_token text) returns text
language plpgsql security definer set search_path = public as $$
declare u text;
begin
  select username into u from campanel_tokens where token = p_token and expires_at > now();
  if u is null then raise exception 'invalid_session'; end if;
  return u;
end $$;

create or replace function public.campanel_issue(p_user text, p_device text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare t text; k text;
begin
  t := replace(gen_random_uuid()::text,'-','') || replace(gen_random_uuid()::text,'-','');
  delete from campanel_tokens where expires_at < now();
  insert into campanel_tokens (token, username, device_label) values (t, p_user, left(coalesce(p_device,''), 80));
  select channel_key into k from campanel_accounts where username = p_user;
  return jsonb_build_object('token', t, 'username', p_user, 'is_admin', p_user = 'admin', 'channel_key', k);
end $$;

create or replace function public.campanel_ping() returns text
language sql security definer set search_path = public as $$ select 'ok'::text $$;

create or replace function public.campanel_login(p_username text, p_pin text, p_device text default null) returns jsonb
language plpgsql security definer set search_path = public as $$
declare u text := btrim(coalesce(p_username,'')); stored text; fails int;
begin
  select count(*) into fails from campanel_login_attempts where username = lower(u) and at > now() - interval '10 minutes';
  if fails >= 8 then return jsonb_build_object('error','too_many_attempts'); end if;
  select pin into stored from campanel_accounts where username = u;
  if stored is null or stored <> coalesce(p_pin,'') then
    insert into campanel_login_attempts (username) values (lower(u));
    delete from campanel_login_attempts where at < now() - interval '1 day';
    return jsonb_build_object('error','wrong_credentials');
  end if;
  delete from campanel_login_attempts where username = lower(u);
  insert into campanel_logs (username, event_text, device_label) values (u, 'Signed in', left(coalesce(p_device,''), 80));
  return campanel_issue(u, p_device);
end $$;

create or replace function public.campanel_register(p_username text, p_pin text, p_device text default null) returns jsonb
language plpgsql security definer set search_path = public as $$
declare u text := btrim(coalesce(p_username,''));
begin
  if u !~ '^[A-Za-z0-9_.-]{2,32}$' then return jsonb_build_object('error','bad_username'); end if;
  if length(coalesce(p_pin,'')) < 4 or length(p_pin) > 64 then return jsonb_build_object('error','bad_pin'); end if;
  if exists (select 1 from campanel_accounts where username = u) then return jsonb_build_object('error','exists'); end if;
  if (select count(*) from campanel_accounts where updated_at > now() - interval '1 hour') > 30 then
    return jsonb_build_object('error','busy');
  end if;
  insert into campanel_accounts (username, pin) values (u, p_pin);
  insert into campanel_logs (username, event_text, device_label) values (u, 'Account created', left(coalesce(p_device,''), 80));
  return campanel_issue(u, p_device);
end $$;

create or replace function public.campanel_session(p_token text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare u text := campanel_uid(p_token); k text;
begin
  update campanel_tokens set expires_at = greatest(expires_at, now() + interval '30 days') where token = p_token;
  select channel_key into k from campanel_accounts where username = u;
  return jsonb_build_object('token', p_token, 'username', u, 'is_admin', u = 'admin', 'channel_key', k);
end $$;

create or replace function public.campanel_logout(p_token text) returns void
language plpgsql security definer set search_path = public as $$
begin
  delete from campanel_sessions where session_id = left(p_token, 16);
  delete from campanel_tokens where token = p_token;
end $$;

create or replace function public.campanel_heartbeat(p_token text, p_device text default null) returns void
language plpgsql security definer set search_path = public as $$
declare u text := campanel_uid(p_token);
begin
  insert into campanel_sessions (session_id, username, device_label, last_seen)
  values (left(p_token, 16), u, left(coalesce(p_device,''), 80), now())
  on conflict (session_id) do update set username = excluded.username, device_label = excluded.device_label, last_seen = now();
end $$;

create or replace function public.campanel_log(p_token text, p_text text, p_device text default null) returns void
language plpgsql security definer set search_path = public as $$
declare u text := campanel_uid(p_token);
begin
  insert into campanel_logs (username, event_text, device_label) values (u, left(coalesce(p_text,''), 300), left(coalesce(p_device,''), 80));
  delete from campanel_logs where created_at < now() - interval '30 days';
end $$;

create or replace function public.campanel_change_pin(p_token text, p_new text) returns void
language plpgsql security definer set search_path = public as $$
declare u text := campanel_uid(p_token);
begin
  if length(coalesce(p_new,'')) < 4 or length(p_new) > 64 then raise exception 'bad_pin'; end if;
  update campanel_accounts set pin = p_new, updated_at = now() where username = u;
  insert into campanel_logs (username, event_text) values (u, 'PIN updated');
end $$;

-- cameras
create or replace function public.campanel_cameras_list(p_token text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare u text := campanel_uid(p_token);
begin
  return coalesce((select jsonb_agg(jsonb_build_object('cam_id', cam_id, 'name', name, 'on_wall', on_wall, 'last_seen', last_seen) order by created_at)
                   from campanel_cameras where owner = u), '[]'::jsonb);
end $$;

create or replace function public.campanel_camera_upsert(p_token text, p_cam_id text, p_name text) returns void
language plpgsql security definer set search_path = public as $$
declare u text := campanel_uid(p_token);
begin
  if coalesce(p_cam_id,'') = '' or length(p_cam_id) > 64 then raise exception 'bad_camera'; end if;
  insert into campanel_cameras (owner, cam_id, name) values (u, p_cam_id, left(coalesce(nullif(btrim(p_name),''),'Camera'), 40))
  on conflict (owner, cam_id) do update set name = excluded.name, last_seen = now();
end $$;

create or replace function public.campanel_camera_set_wall(p_token text, p_cam_id text, p_on_wall boolean) returns void
language plpgsql security definer set search_path = public as $$
declare u text := campanel_uid(p_token);
begin
  update campanel_cameras set on_wall = p_on_wall where owner = u and cam_id = p_cam_id;
end $$;

create or replace function public.campanel_camera_delete(p_token text, p_cam_id text) returns void
language plpgsql security definer set search_path = public as $$
declare u text := campanel_uid(p_token);
begin
  delete from campanel_cameras where owner = u and cam_id = p_cam_id;
end $$;

-- admin only
create or replace function public.campanel_admin_accounts(p_token text) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  if campanel_uid(p_token) <> 'admin' then raise exception 'forbidden'; end if;
  return coalesce((select jsonb_agg(jsonb_build_object('username', username, 'pin', pin, 'updated_at', updated_at) order by username)
                   from campanel_accounts), '[]'::jsonb);
end $$;

create or replace function public.campanel_admin_set_pin(p_token text, p_user text, p_pin text) returns void
language plpgsql security definer set search_path = public as $$
begin
  if campanel_uid(p_token) <> 'admin' then raise exception 'forbidden'; end if;
  if length(coalesce(p_pin,'')) < 4 or length(p_pin) > 64 then raise exception 'bad_pin'; end if;
  update campanel_accounts set pin = p_pin, updated_at = now() where username = p_user;
  insert into campanel_logs (username, event_text) values ('admin', 'PIN reset for ' || p_user);
end $$;

create or replace function public.campanel_admin_delete_account(p_token text, p_user text) returns void
language plpgsql security definer set search_path = public as $$
begin
  if campanel_uid(p_token) <> 'admin' then raise exception 'forbidden'; end if;
  if p_user = 'admin' then raise exception 'forbidden'; end if;
  delete from campanel_sessions where username = p_user;
  delete from campanel_accounts where username = p_user;   -- cascades tokens + cameras
  insert into campanel_logs (username, event_text) values ('admin', 'Account deleted: ' || p_user);
end $$;

create or replace function public.campanel_admin_overview(p_token text) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  if campanel_uid(p_token) <> 'admin' then raise exception 'forbidden'; end if;
  return jsonb_build_object(
    'sessions', coalesce((select jsonb_agg(to_jsonb(s) order by s.last_seen desc) from campanel_sessions s where s.last_seen > now() - interval '60 seconds'), '[]'::jsonb),
    'logs',     coalesce((select jsonb_agg(to_jsonb(l)) from (select * from campanel_logs order by created_at desc limit 40) l), '[]'::jsonb)
  );
end $$;

-- execute permissions: helpers stay private, public API is callable by the anon key
do $$
declare f text;
begin
  for f in select p.oid::regprocedure::text from pg_proc p join pg_namespace n on n.oid = p.pronamespace
           where n.nspname = 'public' and p.proname like 'campanel\_%' loop
    execute format('revoke all on function %s from public, anon, authenticated', f);
  end loop;
  for f in select p.oid::regprocedure::text from pg_proc p join pg_namespace n on n.oid = p.pronamespace
           where n.nspname = 'public' and p.proname like 'campanel\_%'
             and p.proname not in ('campanel_uid', 'campanel_issue') loop
    execute format('grant execute on function %s to anon, authenticated', f);
  end loop;
end $$;

grant usage on schema public to anon, authenticated;

-- ========== 3. Lock down the tables (direct access from the public key is removed) ==========
do $$
declare r record;
begin
  for r in select policyname, tablename from pg_policies where schemaname = 'public' and tablename like 'campanel\_%' loop
    execute format('drop policy %I on public.%I', r.policyname, r.tablename);
  end loop;
end $$;

alter table public.campanel_accounts       enable row level security;
alter table public.campanel_sessions       enable row level security;
alter table public.campanel_logs           enable row level security;
alter table public.campanel_tokens         enable row level security;
alter table public.campanel_login_attempts enable row level security;
alter table public.campanel_cameras        enable row level security;

revoke all on public.campanel_accounts, public.campanel_sessions, public.campanel_logs,
              public.campanel_tokens, public.campanel_login_attempts, public.campanel_cameras
  from anon, authenticated;
