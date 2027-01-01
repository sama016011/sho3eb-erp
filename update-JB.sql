-- ===== JB (main / S1): super-admin panel — lock the link on a device after repeated wrong passwords =====
-- each device (random id kept in the browser) gets N tries (default 5, on by default); after that the super-admin login is refused on that
-- device — even with the right password — until a super admin unlocks it from «🔐 أجهزة المشرف» on another device.
create table if not exists erp_super_devlock(id text primary key, fails int not null default 0, locked boolean not null default false,
  locked_at timestamptz, last_at timestamptz, ip text, ua text, last_user text, unlocked_by text, unlocked_at timestamptz);
alter table erp_super_devlock enable row level security;
revoke all on erp_super_devlock from anon, authenticated;
create or replace function erp_super_pwlock_cfg() returns jsonb language sql stable security definer as $$
  select coalesce((select v from erp_sys where k='super_pwlock'),'{"on":true,"max":5}'::jsonb) $$;
revoke execute on function erp_super_pwlock_cfg() from public, anon, authenticated;
create or replace function erp_super_pwlock_fail(_did text,_user text) returns int language plpgsql security definer as $$
declare cfg jsonb := erp_super_pwlock_cfg(); mx int := greatest(1,coalesce((cfg->>'max')::int,5)); f int;
begin
  if coalesce(cfg->>'on','true')<>'true' or _did is null then return -1; end if;
  insert into erp_super_devlock(id,fails,last_at,ip,ua,last_user) values(_did,1,now(),erp_req_ip(),left(coalesce(nullif(current_setting('request.headers',true),'')::json->>'user-agent',''),200),left(_user,60))
    on conflict(id) do update set fails=erp_super_devlock.fails+1,last_at=now(),ip=excluded.ip,ua=excluded.ua,last_user=excluded.last_user
    returning fails into f;
  if f>=mx then update erp_super_devlock set locked=true,locked_at=now() where id=_did; return 0; end if;
  return mx-f;
end $$;
revoke execute on function erp_super_pwlock_fail(text,text) from public, anon, authenticated;

-- old login paths carry no device id: refused while the lock after wrong passwords is on
create or replace function erp_super_login(_username text,_password text)
returns json language plpgsql security definer as $$
declare u erp_users; tok text; un text := 'super:'||lower(trim(coalesce(_username,''))); g text;
begin
  g := erp_login_guard(un); if g is not null then return json_build_object('error',g); end if;
  select * into u from erp_users where username=lower(trim(coalesce(_username,''))) and is_super and active=true;
  if u.id is null or u.pass_hash<>crypt(coalesce(_password,''),u.pass_hash) then return json_build_object('error','BAD_CREDENTIALS:'||erp_login_failed(un)); end if;
  if erp_devlock_on() or coalesce(erp_super_pwlock_cfg()->>'on','true')='true' then return json_build_object('error','DEVICE_REQUIRED'); end if;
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
  if erp_devlock_on() or coalesce(erp_super_pwlock_cfg()->>'on','true')='true' then return json_build_object('error','DEVICE_REQUIRED'); end if;
  if u.totp_on and not erp_totp_ok(u.totp_secret,_otp) then return json_build_object('error','BAD_OTP:'||erp_login_failed(un)); end if;
  delete from erp_login_fails where username=un;
  tok:=encode(gen_random_bytes(24),'hex');
  insert into erp_sessions(token,user_id,company_id) values(tok,u.id,null);
  return json_build_object('token',tok,'user',json_build_object('id',u.id,'username',u.username,'name',u.name,'role',u.role,'is_super',true),'company',null);
end $$;
create or replace function erp_super_login_dev(_username text,_password text,_otp text,_device text,_name text)
returns json language plpgsql security definer as $$
declare u erp_users; tok text; un text := 'super:'||lower(trim(coalesce(_username,''))); g text; did text := md5('sho3eb-dev:'||coalesce(_device,'')); d erp_super_devices;
  pl boolean := coalesce(erp_super_pwlock_cfg()->>'on','true')='true'; lk erp_super_devlock; left_n int;
begin
  if pl then
    if length(coalesce(_device,''))<16 then return json_build_object('error','DEVICE_REQUIRED'); end if;
    select * into lk from erp_super_devlock where id=did;
    if lk.locked then update erp_super_devlock set last_at=now(), ip=erp_req_ip() where id=did; return json_build_object('error','SUPER_DEVICE_LOCKED:'||left(did,6)); end if;
  end if;
  g := erp_login_guard(un); if g is not null then return json_build_object('error',g); end if;
  select * into u from erp_users where username=lower(trim(coalesce(_username,''))) and is_super and active=true;
  if u.id is null or u.pass_hash<>crypt(coalesce(_password,''),u.pass_hash) then
    left_n := case when pl then erp_super_pwlock_fail(did,lower(trim(coalesce(_username,'')))) else -1 end;
    if left_n=0 then perform erp_login_failed(un); return json_build_object('error','SUPER_DEVICE_LOCKED:'||left(did,6)); end if;
    return json_build_object('error','BAD_CREDENTIALS:'||erp_login_failed(un)||case when left_n>0 then ' DEVLEFT:'||left_n else '' end); end if;
  if u.totp_on and coalesce(_otp,'')='' then return json_build_object('error','OTP_REQUIRED'); end if;
  if u.totp_on and not erp_totp_ok(u.totp_secret,_otp) then
    left_n := case when pl then erp_super_pwlock_fail(did,u.username) else -1 end;
    if left_n=0 then perform erp_login_failed(un); return json_build_object('error','SUPER_DEVICE_LOCKED:'||left(did,6)); end if;
    return json_build_object('error','BAD_OTP:'||erp_login_failed(un)||case when left_n>0 then ' DEVLEFT:'||left_n else '' end); end if;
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
  if pl then update erp_super_devlock set fails=0 where id=did and not locked; end if;
  delete from erp_login_fails where username=un;
  tok:=encode(gen_random_bytes(24),'hex');
  insert into erp_sessions(token,user_id,company_id) values(tok,u.id,null);
  return json_build_object('token',tok,'user',json_build_object('id',u.id,'username',u.username,'name',u.name,'role',u.role,'is_super',true),'company',null);
end $$;
create or replace function erp_super_pwlock_list(_token text) returns json language plpgsql security definer as $$
declare me erp_users;
begin
  me := erp_auth_super(_token);
  return json_build_object('cfg',erp_super_pwlock_cfg(),'devices',coalesce((select json_agg(json_build_object('id',id,'code',left(id,6),'fails',fails,'locked',locked,'locked_at',locked_at,'last',last_at,'ip',ip,'ua',ua,'user',last_user,'unlocked_by',unlocked_by,'unlocked_at',unlocked_at) order by locked desc, last_at desc) from (select * from erp_super_devlock order by last_at desc nulls last limit 200) x),'[]'::json));
end $$;
create or replace function erp_super_pwlock_set(_token text,_op text,_id text,_on boolean,_max int) returns json language plpgsql security definer as $$
declare me erp_users;
begin
  me := erp_auth_super(_token);
  if _op='unlock' then update erp_super_devlock set locked=false,fails=0,unlocked_by=me.username,unlocked_at=now() where id=_id; return json_build_object('ok',found);
  elsif _op='cfg' then insert into erp_sys(k,v) values('super_pwlock',jsonb_build_object('on',coalesce(_on,true),'max',greatest(1,least(20,coalesce(_max,5))))) on conflict(k) do update set v=excluded.v, at=now(); return json_build_object('ok',true);
  elsif _op='clear' then delete from erp_super_devlock where not locked; return json_build_object('ok',true);
  end if;
  raise exception 'BAD_OP';
end $$;
grant execute on function erp_super_login(text,text) to anon, authenticated;
grant execute on function erp_super_login_otp(text,text,text) to anon, authenticated;
grant execute on function erp_super_login_dev(text,text,text,text,text) to anon, authenticated;
grant execute on function erp_super_pwlock_list(text) to anon, authenticated;
grant execute on function erp_super_pwlock_set(text,text,text,boolean,int) to anon, authenticated;
select 'jb_main_ok' as status;
