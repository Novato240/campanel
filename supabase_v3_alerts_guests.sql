-- CamPanel v3: guest (view-only) logins, camera alert settings, saved layouts, Telegram link, offline sweep.
-- Run AFTER supabase_setup.sql. Safe to re-run.

create extension if not exists pg_net with schema extensions;
create extension if not exists pg_cron;

-- ===== columns / tables =====
alter table public.campanel_accounts add column if not exists parent text
  references public.campanel_accounts(username) on delete cascade on update cascade;
alter table public.campanel_accounts add column if not exists control_key text not null
  default (replace(gen_random_uuid()::text,'-','') || replace(gen_random_uuid()::text,'-',''));
alter table public.campanel_accounts add column if not exists tg_chat_id text;
alter table public.campanel_accounts add column if not exists tg_link_code text;

alter table public.campanel_cameras add column if not exists shared boolean not null default false;
alter table public.campanel_cameras add column if not exists active boolean not null default false;
alter table public.campanel_cameras add column if not exists offline_notified boolean not null default false;
alter table public.campanel_cameras add column if not exists alert_offline boolean not null default true;

create table if not exists public.campanel_layouts (
  owner text not null references public.campanel_accounts(username) on delete cascade on update cascade,
  name  text not null,
  data  jsonb not null,
  primary key (owner, name)
);
create table if not exists public.campanel_config (key text primary key, value text not null);
insert into public.campanel_config (key, value)
values ('cron_secret', replace(gen_random_uuid()::text,'-','') || replace(gen_random_uuid()::text,'-',''))
on conflict (key) do nothing;

alter table public.campanel_layouts enable row level security;
alter table public.campanel_config  enable row level security;
revoke all on public.campanel_layouts, public.campanel_config from anon, authenticated;

-- ===== internal helpers =====
create or replace function public.campanel_owner(p_token text) returns text
language plpgsql security definer set search_path = public as $$
declare u text := campanel_uid(p_token);
begin
  if exists (select 1 from campanel_accounts where username = u and parent is not null) then raise exception 'forbidden'; end if;
  return u;
end $$;

create or replace function public.campanel_profile(p_user text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare par text; k text; ck text;
begin
  select parent, channel_key, control_key into par, k, ck from campanel_accounts where username = p_user;
  if par is not null then
    select channel_key into k from campanel_accounts where username = par;   -- guests share the owner's live channel
    ck := null;                                                              -- but never get the control key
  end if;
  return jsonb_build_object('username', p_user, 'is_admin', p_user = 'admin', 'is_guest', par is not null, 'channel_key', k, 'control_key', ck);
end $$;

create or replace function public.campanel_issue(p_user text, p_device text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare t text;
begin
  t := replace(gen_random_uuid()::text,'-','') || replace(gen_random_uuid()::text,'-','');
  delete from campanel_tokens where expires_at < now();
  insert into campanel_tokens (token, username, device_label) values (t, p_user, left(coalesce(p_device,''), 80));
  return jsonb_build_object('token', t) || campanel_profile(p_user);
end $$;

create or replace function public.campanel_session(p_token text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare u text := campanel_uid(p_token);
begin
  update campanel_tokens set expires_at = greatest(expires_at, now() + interval '30 days') where token = p_token;
  return jsonb_build_object('token', p_token) || campanel_profile(u);
end $$;

-- ===== cameras =====
create or replace function public.campanel_cameras_list(p_token text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare u text := campanel_uid(p_token); par text;
begin
  select parent into par from campanel_accounts where username = u;
  if par is null then
    return coalesce((select jsonb_agg(jsonb_build_object('cam_id', cam_id, 'name', name, 'on_wall', on_wall, 'last_seen', last_seen,
                                                          'shared', shared, 'alert_offline', alert_offline) order by created_at)
                     from campanel_cameras where owner = u), '[]'::jsonb);
  end if;
  return coalesce((select jsonb_agg(jsonb_build_object('cam_id', cam_id, 'name', name, 'on_wall', true, 'last_seen', last_seen,
                                                        'shared', true, 'alert_offline', false) order by created_at)
                   from campanel_cameras where owner = par and shared), '[]'::jsonb);
end $$;

create or replace function public.campanel_camera_upsert(p_token text, p_cam_id text, p_name text) returns void
language plpgsql security definer set search_path = public as $$
declare u text := campanel_owner(p_token);
begin
  if coalesce(p_cam_id,'') = '' or length(p_cam_id) > 64 then raise exception 'bad_camera'; end if;
  insert into campanel_cameras (owner, cam_id, name, active) values (u, p_cam_id, left(coalesce(nullif(btrim(p_name),''),'Camera'), 40), true)
  on conflict (owner, cam_id) do update set name = excluded.name, last_seen = now(), active = true, offline_notified = false;
end $$;

drop function if exists public.campanel_camera_ping(text, text);
create or replace function public.campanel_camera_ping(p_token text, p_cam_id text) returns boolean
language plpgsql security definer set search_path = public as $$
declare u text := campanel_owner(p_token); s boolean;
begin
  update campanel_cameras set last_seen = now(), active = true, offline_notified = false
  where owner = u and cam_id = p_cam_id returning shared into s;
  return coalesce(s, false);   -- tells the camera whether guests may watch it
end $$;

create or replace function public.campanel_camera_set_active(p_token text, p_cam_id text, p_active boolean) returns void
language plpgsql security definer set search_path = public as $$
declare u text := campanel_owner(p_token);
begin
  update campanel_cameras set active = p_active, last_seen = now(), offline_notified = false where owner = u and cam_id = p_cam_id;
end $$;

create or replace function public.campanel_camera_set_shared(p_token text, p_cam_id text, p_shared boolean) returns void
language plpgsql security definer set search_path = public as $$
declare u text := campanel_owner(p_token);
begin
  update campanel_cameras set shared = p_shared where owner = u and cam_id = p_cam_id;
end $$;

create or replace function public.campanel_camera_set_alert_offline(p_token text, p_cam_id text, p_on boolean) returns void
language plpgsql security definer set search_path = public as $$
declare u text := campanel_owner(p_token);
begin
  update campanel_cameras set alert_offline = p_on where owner = u and cam_id = p_cam_id;
end $$;

create or replace function public.campanel_camera_set_wall(p_token text, p_cam_id text, p_on_wall boolean) returns void
language plpgsql security definer set search_path = public as $$
declare u text := campanel_owner(p_token);
begin
  update campanel_cameras set on_wall = p_on_wall where owner = u and cam_id = p_cam_id;
end $$;

create or replace function public.campanel_camera_delete(p_token text, p_cam_id text) returns void
language plpgsql security definer set search_path = public as $$
declare u text := campanel_owner(p_token);
begin
  delete from campanel_cameras where owner = u and cam_id = p_cam_id;
end $$;

-- ===== guests (view-only accounts that watch the owner's shared cameras) =====
create or replace function public.campanel_guests_list(p_token text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare u text := campanel_owner(p_token);
begin
  return coalesce((select jsonb_agg(jsonb_build_object('username', username, 'pin', pin) order by username)
                   from campanel_accounts where parent = u), '[]'::jsonb);
end $$;

create or replace function public.campanel_guest_create(p_token text, p_name text, p_pin text) returns text
language plpgsql security definer set search_path = public as $$
declare u text := campanel_owner(p_token); g text;
begin
  if coalesce(p_name,'') !~ '^[A-Za-z0-9_-]{2,24}$' then raise exception 'bad_username'; end if;
  if length(coalesce(p_pin,'')) < 4 or length(p_pin) > 64 then raise exception 'bad_pin'; end if;
  g := u || '.' || p_name;
  if exists (select 1 from campanel_accounts where username = g) then raise exception 'exists'; end if;
  if (select count(*) from campanel_accounts where parent = u) >= 20 then raise exception 'busy'; end if;
  insert into campanel_accounts (username, pin, parent) values (g, p_pin, u);
  insert into campanel_logs (username, event_text) values (u, 'Guest created: ' || g);
  return g;
end $$;

create or replace function public.campanel_guest_delete(p_token text, p_guest text) returns void
language plpgsql security definer set search_path = public as $$
declare u text := campanel_owner(p_token);
begin
  delete from campanel_sessions where username = p_guest and exists (select 1 from campanel_accounts where username = p_guest and parent = u);
  delete from campanel_accounts where username = p_guest and parent = u;
  insert into campanel_logs (username, event_text) values (u, 'Guest deleted: ' || p_guest);
end $$;

-- ===== saved layouts =====
create or replace function public.campanel_layouts_list(p_token text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare u text := campanel_owner(p_token);
begin
  return coalesce((select jsonb_agg(jsonb_build_object('name', name, 'data', data) order by name) from campanel_layouts where owner = u), '[]'::jsonb);
end $$;

create or replace function public.campanel_layout_save(p_token text, p_name text, p_data jsonb) returns void
language plpgsql security definer set search_path = public as $$
declare u text := campanel_owner(p_token);
begin
  if coalesce(btrim(p_name),'') = '' or length(p_name) > 40 then raise exception 'bad_name'; end if;
  if (select count(*) from campanel_layouts where owner = u) >= 30 and not exists (select 1 from campanel_layouts where owner = u and name = p_name) then raise exception 'busy'; end if;
  insert into campanel_layouts (owner, name, data) values (u, btrim(p_name), p_data)
  on conflict (owner, name) do update set data = excluded.data;
end $$;

create or replace function public.campanel_layout_delete(p_token text, p_name text) returns void
language plpgsql security definer set search_path = public as $$
declare u text := campanel_owner(p_token);
begin
  delete from campanel_layouts where owner = u and name = p_name;
end $$;

-- ===== telegram (the linking itself is done by the campanel-alert edge function) =====
create or replace function public.campanel_tg_status(p_token text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare u text := campanel_owner(p_token);
begin
  return jsonb_build_object('linked', (select tg_chat_id is not null from campanel_accounts where username = u));
end $$;

create or replace function public.campanel_tg_unlink(p_token text) returns void
language plpgsql security definer set search_path = public as $$
declare u text := campanel_owner(p_token);
begin
  update campanel_accounts set tg_chat_id = null, tg_link_code = null where username = u;
end $$;

-- ===== admin list now shows who a guest belongs to =====
create or replace function public.campanel_admin_accounts(p_token text) returns jsonb
language plpgsql security definer set search_path = public as $$
begin
  if campanel_uid(p_token) <> 'admin' then raise exception 'forbidden'; end if;
  return coalesce((select jsonb_agg(jsonb_build_object('username', username, 'pin', pin, 'updated_at', updated_at, 'parent', parent) order by username)
                   from campanel_accounts), '[]'::jsonb);
end $$;

-- ===== offline sweep: every minute, tell the edge function about cameras that stopped reporting =====
create or replace function public.campanel_offline_sweep() returns void
language plpgsql security definer set search_path = public, extensions as $$
declare r record; secret text;
begin
  select value into secret from campanel_config where key = 'cron_secret';
  for r in
    select c.owner, c.cam_id, c.name
    from campanel_cameras c join campanel_accounts a on a.username = c.owner
    where c.active and c.alert_offline and not c.offline_notified
      and c.last_seen < now() - interval '3 minutes' and a.tg_chat_id is not null
  loop
    perform net.http_post(
      url := 'https://kdyucquakcjatpvdgzse.supabase.co/functions/v1/campanel-alert',
      headers := jsonb_build_object('Content-Type', 'application/json'),
      body := jsonb_build_object('action', 'offline', 'secret', secret, 'owner', r.owner, 'cam_name', r.name));
    update campanel_cameras set offline_notified = true where owner = r.owner and cam_id = r.cam_id;
  end loop;
end $$;

do $$ begin
  perform cron.unschedule('campanel-offline-sweep');
exception when others then null;
end $$;
select cron.schedule('campanel-offline-sweep', '* * * * *', 'select public.campanel_offline_sweep()');

-- ===== execute permissions =====
do $$
declare f text;
begin
  for f in select p.oid::regprocedure::text from pg_proc p join pg_namespace n on n.oid = p.pronamespace
           where n.nspname = 'public' and p.proname like 'campanel\_%' loop
    execute format('revoke all on function %s from public, anon, authenticated', f);
  end loop;
  for f in select p.oid::regprocedure::text from pg_proc p join pg_namespace n on n.oid = p.pronamespace
           where n.nspname = 'public' and p.proname like 'campanel\_%'
             and p.proname not in ('campanel_uid','campanel_issue','campanel_owner','campanel_profile','campanel_offline_sweep') loop
    execute format('grant execute on function %s to anon, authenticated', f);
  end loop;
end $$;

-- the edge function uses the service_role key: give it access to the (otherwise locked) tables
grant select, insert, update, delete on
  public.campanel_accounts, public.campanel_sessions, public.campanel_logs, public.campanel_tokens,
  public.campanel_login_attempts, public.campanel_cameras, public.campanel_layouts, public.campanel_config
to service_role;
grant usage, select on all sequences in schema public to service_role;
