
-- ===== CQ: security hardening (2FA, sessions, server-side write guard, hidden staff passwords). Safe to re-run =====
alter table erp_users add column if not exists totp_secret text;
alter table erp_users add column if not exists totp_on boolean not null default false;
alter table erp_sessions add column if not exists ip text;
alter table erp_sessions add column if not exists ua text;

create or replace function erp_sess_meta() returns trigger language plpgsql as $$
declare h json;
begin
  begin h := nullif(current_setting('request.headers', true),'')::json; exception when others then h := null; end;
  NEW.ip := coalesce(NEW.ip, nullif(erp_req_ip(),''));
  NEW.ua := coalesce(NEW.ua, left(h->>'user-agent',200));
  return NEW;
end $$;
drop trigger if exists erp_sess_meta on erp_sessions;
create trigger erp_sess_meta before insert on erp_sessions for each row execute function erp_sess_meta();

-- who is calling (used by the write guard below)
create or replace function erp_auth(_token text)
returns erp_users language plpgsql security definer stable as $$
declare s erp_sessions; u erp_users;
begin
  select * into s from erp_sessions where token=_token and expires_at>now();
  if s.token is null then raise exception 'AUTH'; end if;
  select * into u from erp_users where id=s.user_id and active=true;
  if u.id is null then raise exception 'AUTH'; end if;
  perform erp_company_here(u.company_id);
  perform set_config('erp.role', coalesce(u.role,''), true);
  perform set_config('erp.user', coalesce(u.username,''), true);
  return u;
end $$;

-- passwords shown to the owner are kept apart from the staff profiles (no longer readable by every user)
create table if not exists erp_staff_pw(company_id uuid not null, username text not null, pw text, at timestamptz not null default now(), primary key(company_id,username));
alter table erp_staff_pw enable row level security;

create or replace function erp_docs_guard() returns trigger language plpgsql security definer as $$
declare r text := coalesce(current_setting('erp.role', true),''); u text := coalesce(current_setting('erp.user', true),'');
  adm boolean; prot text[] := array['permcfg','flow','unvoidUsers','revertUsers','auditcfg','trial','docDays'];
begin
  adm := r in ('','owner','manager');
  if TG_OP='DELETE' then
    if not adm and (OLD.collection in ('staff','auditlog') or (OLD.collection='kv' and OLD.id=any(prot))) then raise exception 'FORBIDDEN'; end if;
    return OLD;
  end if;
  if NEW.collection='staff' and NEW.data ? 'pw' then
    if coalesce(NEW.data->>'pw','')<>'' and (adm or NEW.id=u) then
      insert into erp_staff_pw(company_id,username,pw) values(NEW.company_id,NEW.id,NEW.data->>'pw')
        on conflict(company_id,username) do update set pw=excluded.pw, at=now();
    end if;
    NEW.data := NEW.data - 'pw';
  end if;
  if not adm then
    if NEW.collection='staff' then
      if NEW.id is distinct from u then raise exception 'FORBIDDEN'; end if;
      -- a user may edit his own profile but never his job / permissions
      NEW.data := (NEW.data - 'job' - 'perms' - 'role')
        || jsonb_strip_nulls(jsonb_build_object('job', case when TG_OP='UPDATE' then OLD.data->'job' end,
                                                'perms', case when TG_OP='UPDATE' then OLD.data->'perms' end,
                                                'role', case when TG_OP='UPDATE' then OLD.data->'role' end));
    elsif NEW.collection='kv' and NEW.id=any(prot) then raise exception 'FORBIDDEN';
    elsif NEW.collection='auditlog' and TG_OP='UPDATE' then raise exception 'FORBIDDEN';
    end if;
  end if;
  return NEW;
end $$;
drop trigger if exists erp_docs_guard on erp_docs;
create trigger erp_docs_guard before insert or update or delete on erp_docs for each row execute function erp_docs_guard();
-- move the passwords already stored in profiles
insert into erp_staff_pw(company_id,username,pw)
  select company_id,id,data->>'pw' from erp_docs where collection='staff' and coalesce(data->>'pw','')<>''
  on conflict(company_id,username) do update set pw=excluded.pw;
update erp_docs set data=data-'pw' where collection='staff' and data ? 'pw';

create or replace function erp_staff_pw(_token text) returns json language plpgsql security definer as $$
declare me erp_users;
begin
  me := erp_auth(_token);
  if me.role not in ('owner','manager') then raise exception 'FORBIDDEN'; end if;
  return coalesce((select json_object_agg(username,pw) from erp_staff_pw where company_id=me.company_id),'{}'::json);
end $$;

-- ---- TOTP (Google Authenticator / Microsoft Authenticator) ----
create or replace function erp_b32e(_b bytea) returns text language plpgsql immutable as $$
declare a text:='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; bits bigint:=0; n int:=0; o text:=''; i int;
begin
  for i in 0..length(_b)-1 loop
    bits := (bits<<8) | get_byte(_b,i); n := n+8;
    while n>=5 loop o := o||substr(a,((bits>>(n-5))&31)::int+1,1); n := n-5; bits := bits & ((1::bigint<<n)-1); end loop;
  end loop;
  if n>0 then o := o||substr(a,((bits<<(5-n))&31)::int+1,1); end if;
  return o;
end $$;
create or replace function erp_b32d(_s text) returns bytea language plpgsql immutable as $$
declare a text:='ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; bits bigint:=0; n int:=0; o bytea:=''::bytea; c text; v int; s text;
begin
  s := upper(regexp_replace(coalesce(_s,''),'[^A-Za-z2-7]','','g'));
  for i in 1..length(s) loop
    c := substr(s,i,1); v := position(c in a)-1; if v<0 then continue; end if;
    bits := (bits<<5) | v; n := n+5;
    if n>=8 then o := o || set_byte('\x00'::bytea,0,((bits>>(n-8))&255)::int); n := n-8; bits := bits & ((1::bigint<<n)-1); end if;
  end loop;
  return o;
end $$;
create or replace function erp_totp(_secret text,_step bigint) returns text language plpgsql immutable as $$
declare h bytea; o int; bin bigint;
begin
  h := hmac(decode(lpad(to_hex(_step),16,'0'),'hex'), erp_b32d(_secret), 'sha1');
  o := get_byte(h,19) & 15;
  bin := ((get_byte(h,o)&127)::bigint<<24) | (get_byte(h,o+1)::bigint<<16) | (get_byte(h,o+2)::bigint<<8) | get_byte(h,o+3);
  return lpad((bin % 1000000)::text,6,'0');
end $$;
create or replace function erp_totp_ok(_secret text,_code text) returns boolean language plpgsql stable as $$
declare st bigint := floor(extract(epoch from now())/30); c text := regexp_replace(coalesce(_code,''),'\D','','g');
begin
  if coalesce(_secret,'')='' or length(c)<>6 then return false; end if;
  return c in (erp_totp(_secret,st-1), erp_totp(_secret,st), erp_totp(_secret,st+1));
end $$;
revoke execute on function erp_totp(text,bigint) from public, anon, authenticated;
revoke execute on function erp_totp_ok(text,text) from public, anon, authenticated;

create or replace function erp_2fa_begin(_token text) returns json language plpgsql security definer as $$
declare me erp_users; sec text := erp_b32e(gen_random_bytes(20));
begin
  me := erp_auth(_token);
  if me.totp_on then raise exception 'ALREADY_ON'; end if;
  update erp_users set totp_secret=sec where id=me.id;
  return json_build_object('secret',sec,'user',me.username);
end $$;
create or replace function erp_2fa_enable(_token text,_code text) returns json language plpgsql security definer as $$
declare me erp_users;
begin
  me := erp_auth(_token);
  if not erp_totp_ok(me.totp_secret,_code) then raise exception 'BAD_OTP'; end if;
  update erp_users set totp_on=true where id=me.id;
  delete from erp_sessions where user_id=me.id and token<>_token;
  return json_build_object('ok',true);
end $$;
create or replace function erp_2fa_disable(_token text,_code text) returns json language plpgsql security definer as $$
declare me erp_users;
begin
  me := erp_auth(_token);
  if me.totp_on and not erp_totp_ok(me.totp_secret,_code) then raise exception 'BAD_OTP'; end if;
  update erp_users set totp_on=false, totp_secret=null where id=me.id;
  return json_build_object('ok',true);
end $$;
-- the owner can switch off 2FA for an employee who lost his phone
create or replace function erp_2fa_reset(_token text,_user uuid) returns json language plpgsql security definer as $$
declare me erp_users;
begin
  me := erp_auth(_token);
  if me.role<>'owner' then raise exception 'FORBIDDEN'; end if;
  update erp_users set totp_on=false, totp_secret=null where id=_user and company_id=me.company_id and role<>'owner';
  return json_build_object('ok',true);
end $$;
create or replace function erp_2fa_status(_token text) returns json language plpgsql security definer as $$
declare me erp_users;
begin
  me := erp_auth(_token);
  return json_build_object('on',me.totp_on,
    'users',case when me.role in ('owner','manager') then (select json_object_agg(id,totp_on) from erp_users where company_id=me.company_id) end);
end $$;

-- second login step for accounts with 2FA (erp_login2 answers OTP_REQUIRED)
create or replace function erp_login2(_username text,_password text,_company uuid)
returns json language plpgsql security definer as $$
declare u erp_users; c erp_companies; tok text; un text := lower(trim(coalesce(_username,''))); g text;
begin
  g := erp_login_guard(un); if g is not null then return json_build_object('error',g); end if;
  select * into u from erp_users where username=un and active=true;
  if u.id is null or u.is_super or u.company_id is distinct from _company or u.pass_hash<>crypt(coalesce(_password,''),u.pass_hash) then
    return json_build_object('error','BAD_CREDENTIALS:'||erp_login_failed(un)); end if;
  perform erp_company_here(u.company_id);
  if u.totp_on then return json_build_object('error','OTP_REQUIRED'); end if;
  delete from erp_login_fails where username=un;
  select * into c from erp_companies where id=u.company_id;
  tok:=encode(gen_random_bytes(24),'hex');
  insert into erp_sessions(token,user_id,company_id) values(tok,u.id,u.company_id);
  return json_build_object('token',tok,'user',json_build_object('id',u.id,'company_id',u.company_id,'name',u.name,'role',u.role,'username',u.username,'is_super',false),
    'company',json_build_object('id',c.id,'name',c.name,'logo',c.logo,'link',c.link,'code',c.code));
end $$;
create or replace function erp_login_otp(_username text,_password text,_company uuid,_otp text)
returns json language plpgsql security definer as $$
declare u erp_users; c erp_companies; tok text; un text := lower(trim(coalesce(_username,''))); g text;
begin
  g := erp_login_guard(un); if g is not null then return json_build_object('error',g); end if;
  select * into u from erp_users where username=un and active=true;
  if u.id is null or u.is_super or u.company_id is distinct from _company or u.pass_hash<>crypt(coalesce(_password,''),u.pass_hash) then
    return json_build_object('error','BAD_CREDENTIALS:'||erp_login_failed(un)); end if;
  perform erp_company_here(u.company_id);
  if u.totp_on and not erp_totp_ok(u.totp_secret,_otp) then return json_build_object('error','BAD_OTP:'||erp_login_failed(un)); end if;
  delete from erp_login_fails where username=un;
  select * into c from erp_companies where id=u.company_id;
  tok:=encode(gen_random_bytes(24),'hex');
  insert into erp_sessions(token,user_id,company_id) values(tok,u.id,u.company_id);
  return json_build_object('token',tok,'user',json_build_object('id',u.id,'company_id',u.company_id,'name',u.name,'role',u.role,'username',u.username,'is_super',false),
    'company',json_build_object('id',c.id,'name',c.name,'logo',c.logo,'link',c.link,'code',c.code));
end $$;
create or replace function erp_login(_username text,_password text)
returns json language plpgsql security definer as $$
declare u erp_users; c erp_companies; tok text; un text := lower(trim(coalesce(_username,''))); g text;
begin
  g := erp_login_guard(un); if g is not null then return json_build_object('error',g); end if;
  select * into u from erp_users where username=un and active=true;
  if u.id is null or u.is_super or u.pass_hash<>crypt(coalesce(_password,''),u.pass_hash) then
    return json_build_object('error','BAD_CREDENTIALS:'||erp_login_failed(un)); end if;
  perform erp_company_here(u.company_id);
  if u.totp_on then return json_build_object('error','OTP_REQUIRED'); end if;
  delete from erp_login_fails where username=un;
  select * into c from erp_companies where id=u.company_id;
  tok:=encode(gen_random_bytes(24),'hex');
  insert into erp_sessions(token,user_id,company_id) values(tok,u.id,u.company_id);
  return json_build_object('token',tok,'user',json_build_object('id',u.id,'company_id',u.company_id,'name',u.name,'role',u.role,'username',u.username,'is_super',false),
    'company',json_build_object('id',c.id,'name',c.name,'logo',c.logo,'link',c.link,'code',c.code));
end $$;

-- ---- sessions (devices) ----
create or replace function erp_sessions_list(_token text,_all boolean default false) returns json language plpgsql security definer as $$
declare me erp_users;
begin
  me := erp_auth(_token);
  if _all and me.role not in ('owner','manager') and not me.is_super then raise exception 'FORBIDDEN'; end if;
  return coalesce((select json_agg(json_build_object('sid',left(md5(s.token),12),'user',u.username,'name',u.name,'at',s.created_at,'exp',s.expires_at,
      'ip',s.ip,'ua',s.ua,'me',s.token=_token) order by s.created_at desc)
    from erp_sessions s join erp_users u on u.id=s.user_id
    where s.expires_at>now() and (case when _all then s.company_id is not distinct from me.company_id else s.user_id=me.id end)),'[]'::json);
end $$;
create or replace function erp_session_revoke(_token text,_sid text) returns json language plpgsql security definer as $$
declare me erp_users; n int;
begin
  me := erp_auth(_token);
  if _sid='others' then delete from erp_sessions where user_id=me.id and token<>_token;
  elsif me.role in ('owner','manager') or me.is_super then delete from erp_sessions where left(md5(token),12)=_sid and company_id is not distinct from me.company_id and token<>_token;
  else delete from erp_sessions where left(md5(token),12)=_sid and user_id=me.id and token<>_token; end if;
  get diagnostics n = row_count;
  return json_build_object('ok',true,'n',n);
end $$;
create or replace function erp_login_log(_token text) returns json language plpgsql security definer as $$
declare me erp_users;
begin
  me := erp_auth(_token);
  if me.role not in ('owner','manager') and not me.is_super then raise exception 'FORBIDDEN'; end if;
  return coalesce((select json_agg(json_build_object('user',f.username,'ip',f.ip,'at',f.at) order by f.at desc) from (select * from erp_login_fails f
     where f.at>now()-interval '1 day' and (me.is_super or f.username in (select username from erp_users where company_id=me.company_id)) order by f.at desc limit 200) f),'[]'::json);
end $$;
grant execute on function erp_staff_pw(text) to anon, authenticated;
grant execute on function erp_2fa_begin(text) to anon, authenticated;
grant execute on function erp_2fa_enable(text,text) to anon, authenticated;
grant execute on function erp_2fa_disable(text,text) to anon, authenticated;
grant execute on function erp_2fa_reset(text,uuid) to anon, authenticated;
grant execute on function erp_2fa_status(text) to anon, authenticated;
grant execute on function erp_login_otp(text,text,uuid,text) to anon, authenticated;
grant execute on function erp_sessions_list(text,boolean) to anon, authenticated;
grant execute on function erp_session_revoke(text,text) to anon, authenticated;
grant execute on function erp_login_log(text) to anon, authenticated;
select 'cq_common_ok' as status;

-- ===== CQ (main only): 2FA for the platform admin =====
create or replace function erp_super_login(_username text,_password text)
returns json language plpgsql security definer as $$
declare u erp_users; tok text; un text := 'super:'||lower(trim(coalesce(_username,''))); g text;
begin
  g := erp_login_guard(un); if g is not null then return json_build_object('error',g); end if;
  select * into u from erp_users where username=lower(trim(coalesce(_username,''))) and is_super and active=true;
  if u.id is null or u.pass_hash<>crypt(coalesce(_password,''),u.pass_hash) then return json_build_object('error','BAD_CREDENTIALS:'||erp_login_failed(un)); end if;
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
  if u.totp_on and not erp_totp_ok(u.totp_secret,_otp) then return json_build_object('error','BAD_OTP:'||erp_login_failed(un)); end if;
  delete from erp_login_fails where username=un;
  tok:=encode(gen_random_bytes(24),'hex');
  insert into erp_sessions(token,user_id,company_id) values(tok,u.id,null);
  return json_build_object('token',tok,'user',json_build_object('id',u.id,'username',u.username,'name',u.name,'role',u.role,'is_super',true),'company',null);
end $$;
grant execute on function erp_super_login(text,text) to anon, authenticated;
grant execute on function erp_super_login_otp(text,text,text) to anon, authenticated;
create or replace function erp_companies_list(_token text)
returns json language plpgsql security definer stable as $$
declare me erp_users;
begin
  me := erp_auth_super(_token);
  return coalesce((select json_agg(json_build_object(
      'id',c.id,'name',c.name,'link',c.link,'logo',c.logo,'code',c.code,'max_users',c.max_users,
      'server_code',c.server_code,'split',c.split,
      'users',(select count(*) from erp_users u where u.company_id=c.id),
      'admin_user',(select u.username from erp_users u where u.company_id=c.id and u.role='owner' order by u.created_at limit 1),
      'admin_name',(select u.name from erp_users u where u.company_id=c.id and u.role='owner' order by u.created_at limit 1),
      'admin_pw',coalesce(c.admin_pw,(select p.pw from erp_staff_pw p where p.company_id=c.id
             and p.username=(select u.username from erp_users u where u.company_id=c.id and u.role='owner' order by u.created_at limit 1))),
      'created_at',c.created_at) order by c.code) from erp_companies c),'[]'::json);
end $$;
select 'cq_main_ok' as status;
