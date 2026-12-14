
-- ===== CS: fix login guard ("ip" ambiguous when the request has an IP header) =====
create or replace function erp_login_guard(_u text) returns text language plpgsql security definer as $$
declare n int; first_at timestamptz; _ip text := erp_req_ip(); m int;
begin
  delete from erp_login_fails f where f.at < now() - interval '1 day';
  select count(*), min(f.at) into n, first_at from erp_login_fails f where f.username=_u and f.at > now() - interval '15 minutes';
  if n >= 5 then m := greatest(1, ceil(extract(epoch from (first_at + interval '15 minutes' - now()))/60)::int); return 'LOCKED:'||m; end if;
  if _ip<>'' then
    select count(*), min(f.at) into n, first_at from erp_login_fails f where f.ip=_ip and f.at > now() - interval '15 minutes';
    if n >= 30 then m := greatest(1, ceil(extract(epoch from (first_at + interval '15 minutes' - now()))/60)::int); return 'LOCKED:'||m; end if;
  end if;
  return null;
end $$;
revoke execute on function erp_login_guard(text) from public, anon, authenticated;
select 'cs_fix_ok' as status;

-- ===== CS (main only): restrict the platform admin to approved devices (optional) =====
create table if not exists erp_sys(k text primary key, v jsonb, at timestamptz not null default now());
alter table erp_sys enable row level security;
create table if not exists erp_super_devices(id text primary key, name text, ua text, ip text, approved boolean not null default false,
  created_at timestamptz not null default now(), last_at timestamptz);
alter table erp_super_devices enable row level security;
create or replace function erp_devlock_on() returns boolean language sql stable security definer as $$
  select coalesce((select (v->>'on')::boolean from erp_sys where k='super_devlock'),false) $$;
revoke execute on function erp_devlock_on() from public, anon, authenticated;

-- old login paths refuse while the device lock is on (they cannot tell which device is used)
create or replace function erp_super_login(_username text,_password text)
returns json language plpgsql security definer as $$
declare u erp_users; tok text; un text := 'super:'||lower(trim(coalesce(_username,''))); g text;
begin
  g := erp_login_guard(un); if g is not null then return json_build_object('error',g); end if;
  select * into u from erp_users where username=lower(trim(coalesce(_username,''))) and is_super and active=true;
  if u.id is null or u.pass_hash<>crypt(coalesce(_password,''),u.pass_hash) then return json_build_object('error','BAD_CREDENTIALS:'||erp_login_failed(un)); end if;
  if erp_devlock_on() then return json_build_object('error','DEVICE_REQUIRED'); end if;
  if u.totp_on then return json_build_object('error','OTP_REQUIRED'); end if;
  delete from erp_login_fails where username=un;
  tok:=encode(gen_random_bytes(24),'hex');
  insert into erp_sessions(token,user_id,company_id) values(tok,u.id,null);
  return json_build_object('token',tok,'user',json_build_object('id',u.id,'username',u.username,'name',u.name,'role',u.role,'is_super',true),'company',null);
end $$;
create or replace function erp_super_login_otp(_username text,_password text,_otp text)
returns json language plpgsql security definer as $$
declare u erp_users; tok text; un text := 'super:'||lower(trim(coalesce(_username,''))); g text;
begin
  g := erp_login_guard(un); if g is not null then return json_build_object('error',g); end if;
  select * into u from erp_users where username=lower(trim(coalesce(_username,''))) and is_super and active=true;
  if u.id is null or u.pass_hash<>crypt(coalesce(_password,''),u.pass_hash) then return json_build_object('error','BAD_CREDENTIALS:'||erp_login_failed(un)); end if;
  if erp_devlock_on() then return json_build_object('error','DEVICE_REQUIRED'); end if;
  if u.totp_on and not erp_totp_ok(u.totp_secret,_otp) then return json_build_object('error','BAD_OTP:'||erp_login_failed(un)); end if;
  delete from erp_login_fails where username=un;
  tok:=encode(gen_random_bytes(24),'hex');
  insert into erp_sessions(token,user_id,company_id) values(tok,u.id,null);
  return json_build_object('token',tok,'user',json_build_object('id',u.id,'username',u.username,'name',u.name,'role',u.role,'is_super',true),'company',null);
end $$;
-- login with the device id (always used by the new screen)
create or replace function erp_super_login_dev(_username text,_password text,_otp text,_device text,_name text)
returns json language plpgsql security definer as $$
declare u erp_users; tok text; un text := 'super:'||lower(trim(coalesce(_username,''))); g text; did text := md5('sho3eb-dev:'||coalesce(_device,'')); d erp_super_devices;
begin
  g := erp_login_guard(un); if g is not null then return json_build_object('error',g); end if;
  select * into u from erp_users where username=lower(trim(coalesce(_username,''))) and is_super and active=true;
  if u.id is null or u.pass_hash<>crypt(coalesce(_password,''),u.pass_hash) then return json_build_object('error','BAD_CREDENTIALS:'||erp_login_failed(un)); end if;
  if u.totp_on and coalesce(_otp,'')='' then return json_build_object('error','OTP_REQUIRED'); end if;
  if u.totp_on and not erp_totp_ok(u.totp_secret,_otp) then return json_build_object('error','BAD_OTP:'||erp_login_failed(un)); end if;
  if erp_devlock_on() then
    if length(coalesce(_device,''))<16 then return json_build_object('error','DEVICE_REQUIRED'); end if;
    select * into d from erp_super_devices where id=did;
    if d.id is null then
      insert into erp_super_devices(id,name,ua,ip,approved) values(did,left(coalesce(_name,''),80),left(coalesce(nullif(current_setting('request.headers',true),'')::json->>'user-agent',''),200),erp_req_ip(),false);
      return json_build_object('error','DEVICE_PENDING:'||left(did,6));
    elsif not d.approved then return json_build_object('error','DEVICE_PENDING:'||left(did,6));
    end if;
    update erp_super_devices set last_at=now(), ip=erp_req_ip() where id=did;
  end if;
  delete from erp_login_fails where username=un;
  tok:=encode(gen_random_bytes(24),'hex');
  insert into erp_sessions(token,user_id,company_id) values(tok,u.id,null);
  return json_build_object('token',tok,'user',json_build_object('id',u.id,'username',u.username,'name',u.name,'role',u.role,'is_super',true),'company',null);
end $$;
create or replace function erp_super_devices_list(_token text,_device text) returns json language plpgsql security definer as $$
declare me erp_users;
begin
  me := erp_auth_super(_token);
  return json_build_object('on',erp_devlock_on(),'me',md5('sho3eb-dev:'||coalesce(_device,'')),
    'devices',coalesce((select json_agg(json_build_object('id',id,'code',left(id,6),'name',name,'ua',ua,'ip',ip,'approved',approved,'at',created_at,'last',last_at) order by approved desc, created_at desc) from erp_super_devices),'[]'::json));
end $$;
create or replace function erp_super_devices_set(_token text,_op text,_id text,_device text,_name text) returns json language plpgsql security definer as $$
declare me erp_users; mine text := md5('sho3eb-dev:'||coalesce(_device,''));
begin
  me := erp_auth_super(_token);
  if _op='on' then
    if length(coalesce(_device,''))<16 then raise exception 'DEVICE_REQUIRED'; end if;
    insert into erp_super_devices(id,name,ua,ip,approved,last_at) values(mine,left(coalesce(_name,''),80),left(coalesce(nullif(current_setting('request.headers',true),'')::json->>'user-agent',''),200),erp_req_ip(),true,now())
      on conflict(id) do update set approved=true, name=coalesce(nullif(excluded.name,''),erp_super_devices.name);
    insert into erp_sys(k,v) values('super_devlock','{"on":true}') on conflict(k) do update set v='{"on":true}', at=now();
  elsif _op='off' then
    insert into erp_sys(k,v) values('super_devlock','{"on":false}') on conflict(k) do update set v='{"on":false}', at=now();
  elsif _op='approve' then update erp_super_devices set approved=true where id=_id;
  elsif _op='rename' then update erp_super_devices set name=left(coalesce(_name,''),80) where id=_id;
  elsif _op='remove' then
    if _id=mine and erp_devlock_on() then raise exception 'CANNOT_REMOVE_SELF'; end if;
    delete from erp_super_devices where id=_id;
    -- sign out sessions are not tied to devices; removing a device blocks its next login
  else raise exception 'BAD_OP'; end if;
  return json_build_object('ok',true);
end $$;
grant execute on function erp_super_login(text,text) to anon, authenticated;
grant execute on function erp_super_login_otp(text,text,text) to anon, authenticated;
grant execute on function erp_super_login_dev(text,text,text,text,text) to anon, authenticated;
grant execute on function erp_super_devices_list(text,text) to anon, authenticated;
grant execute on function erp_super_devices_set(text,text,text,text,text) to anon, authenticated;
select 'cs_main_ok' as status;
