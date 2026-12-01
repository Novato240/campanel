-- CamPanel v4: admin switch for open sign-ups. Safe to re-run. Run in Supabase Dashboard -> SQL Editor.
insert into public.campanel_config (key, value) values ('registration_open', 'true') on conflict (key) do nothing;

create or replace function public.campanel_registration_open() returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce((select value from campanel_config where key = 'registration_open'), 'true') = 'true'
$$;

create or replace function public.campanel_admin_set_registration(p_token text, p_open boolean) returns void
language plpgsql security definer set search_path = public as $$
begin
  if campanel_uid(p_token) <> 'admin' then raise exception 'forbidden'; end if;
  insert into campanel_config (key, value) values ('registration_open', case when p_open then 'true' else 'false' end)
  on conflict (key) do update set value = excluded.value;
  insert into campanel_logs (username, event_text) values ('admin', case when p_open then 'Sign-ups opened' else 'Sign-ups closed' end);
end $$;

create or replace function public.campanel_register(p_username text, p_pin text, p_device text default null) returns jsonb
language plpgsql security definer set search_path = public as $$
declare u text := btrim(coalesce(p_username,''));
begin
  if not campanel_registration_open() then return jsonb_build_object('error','registration_closed'); end if;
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

revoke all on function public.campanel_registration_open() from public, anon, authenticated;
revoke all on function public.campanel_admin_set_registration(text, boolean) from public, anon, authenticated;
revoke all on function public.campanel_register(text, text, text) from public, anon, authenticated;
grant execute on function public.campanel_registration_open() to anon, authenticated;
grant execute on function public.campanel_admin_set_registration(text, boolean) to anon, authenticated;
grant execute on function public.campanel_register(text, text, text) to anon, authenticated;
