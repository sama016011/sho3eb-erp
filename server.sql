-- Sho3eb ERP local server schema (base + perf + v4 common). Safe to re-run.
-- CU: before updating, stop requests stuck for more than 2 minutes so the update never waits behind them
select pg_terminate_backend(pid) from pg_stat_activity where datname=current_database() and pid<>pg_backend_pid() and backend_type='client backend' and state<>'idle' and query_start < now()-interval '2 minutes';

create extension if not exists pgcrypto;

create table if not exists erp_companies (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  created_at timestamptz not null default now()
);
alter table erp_companies add column if not exists link text;
update erp_companies set link=null where link ~ '[/:]' or link ilike 'http%';
create unique index if not exists erp_companies_link_uniq on erp_companies(link) where link is not null;
alter table erp_companies add column if not exists logo text;

create table if not exists erp_users (
  id uuid primary key default gen_random_uuid(),
  company_id uuid references erp_companies(id) on delete cascade,
  username text not null,
  pass_hash text not null,
  name text,
  role text not null default 'staff',
  active boolean not null default true,
  created_at timestamptz not null default now(),
  unique (username)
);
alter table erp_users add column if not exists is_super boolean not null default false;
alter table erp_users alter column company_id drop not null;

create table if not exists erp_sessions (
  token text primary key,
  user_id uuid not null references erp_users(id) on delete cascade,
  company_id uuid,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null default now() + interval '60 days'
);
alter table erp_sessions alter column company_id drop not null;
create index if not exists erp_sessions_uid on erp_sessions(user_id);

create table if not exists erp_docs (
  company_id uuid not null references erp_companies(id) on delete cascade,
  collection text not null,
  id text not null,
  data jsonb not null default '{}',
  updated_at timestamptz not null default now(),
  primary key (company_id, collection, id)
);
create index if not exists erp_docs_cc on erp_docs (company_id, collection);

create table if not exists erp_platform (k text primary key, v jsonb not null default '{}');

alter table erp_companies enable row level security;
alter table erp_users     enable row level security;
alter table erp_sessions  enable row level security;
alter table erp_docs      enable row level security;
alter table erp_platform  enable row level security;

create or replace function erp_auth(_token text)
returns erp_users language plpgsql security definer stable as $$
declare s erp_sessions; u erp_users;
begin
  select * into s from erp_sessions where token=_token and expires_at>now();
  if s.token is null then raise exception 'AUTH'; end if;
  select * into u from erp_users where id=s.user_id and active=true;
  if u.id is null then raise exception 'AUTH'; end if;
  return u;
end $$;

create or replace function erp_auth_super(_token text)
returns erp_users language plpgsql security definer stable as $$
declare u erp_users; begin u:=erp_auth(_token); if not u.is_super then raise exception 'FORBIDDEN'; end if; return u; end $$;

create or replace function erp_super_exists()
returns boolean language sql security definer stable as $$ select exists(select 1 from erp_users where is_super) $$;

create or replace function erp_super_bootstrap(_username text,_password text)
returns json language plpgsql security definer as $$
declare uid uuid; tok text;
begin
  if coalesce(trim(_username),'')='' or coalesce(_password,'')='' then raise exception 'MISSING'; end if;
  if exists(select 1 from erp_users where is_super) then raise exception 'SUPER_EXISTS'; end if;
  if exists(select 1 from erp_users where username=lower(trim(_username))) then raise exception 'USERNAME_TAKEN'; end if;
  insert into erp_users(company_id,username,pass_hash,name,role,is_super)
    values(null,lower(trim(_username)),crypt(_password,gen_salt('bf')),trim(_username),'owner',true) returning id into uid;
  tok:=encode(gen_random_bytes(24),'hex');
  insert into erp_sessions(token,user_id,company_id) values(tok,uid,null);
  return json_build_object('token',tok,'user',json_build_object('id',uid,'username',lower(trim(_username)),'name',trim(_username),'role','owner','is_super',true),'company',null);
end $$;

create or replace function erp_super_login(_username text,_password text)
returns json language plpgsql security definer as $$
declare u erp_users; tok text;
begin
  select * into u from erp_users where username=lower(trim(_username)) and is_super and active=true;
  if u.id is null or u.pass_hash<>crypt(_password,u.pass_hash) then raise exception 'BAD_CREDENTIALS'; end if;
  tok:=encode(gen_random_bytes(24),'hex');
  insert into erp_sessions(token,user_id,company_id) values(tok,u.id,null);
  return json_build_object('token',tok,'user',json_build_object('id',u.id,'username',u.username,'name',u.name,'role',u.role,'is_super',true),'company',null);
end $$;

create or replace function erp_login(_username text,_password text)
returns json language plpgsql security definer as $$
declare u erp_users; c erp_companies; tok text;
begin
  select * into u from erp_users where username=lower(trim(_username)) and active=true;
  if u.id is null or u.is_super or u.pass_hash<>crypt(_password,u.pass_hash) then raise exception 'BAD_CREDENTIALS'; end if;
  select * into c from erp_companies where id=u.company_id;
  tok:=encode(gen_random_bytes(24),'hex');
  insert into erp_sessions(token,user_id,company_id) values(tok,u.id,u.company_id);
  return json_build_object('token',tok,'user',json_build_object('id',u.id,'company_id',u.company_id,'name',u.name,'role',u.role,'username',u.username,'is_super',false),
    'company',json_build_object('id',c.id,'name',c.name,'logo',c.logo,'link',c.link));
end $$;

create or replace function erp_me(_token text)
returns json language plpgsql security definer stable as $$
declare u erp_users; c erp_companies;
begin
  u := erp_auth(_token);
  if u.is_super then
    return json_build_object('user',json_build_object('id',u.id,'username',u.username,'name',u.name,'role',u.role,'is_super',true),'company',null);
  end if;
  select * into c from erp_companies where id=u.company_id;
  return json_build_object('user',json_build_object('id',u.id,'company_id',u.company_id,'name',u.name,'role',u.role,'username',u.username,'is_super',false),
    'company',json_build_object('id',c.id,'name',c.name,'logo',c.logo,'link',c.link));
end $$;

create or replace function erp_logout(_token text)
returns json language plpgsql security definer as $$
begin delete from erp_sessions where token=_token; return json_build_object('ok',true); end $$;

drop function if exists erp_company_brand(uuid);
create or replace function erp_company_brand(_key text)
returns json language sql security definer stable as $$
  select json_build_object('name',name,'logo',logo) from erp_companies
   where id::text=_key or link=_key limit 1 $$;

create or replace function erp_platform_get()
returns json language sql security definer stable as $$
  select coalesce((select v from erp_platform where k='branding'),'{}'::jsonb)::json $$;
create or replace function erp_platform_set(_token text,_v jsonb)
returns json language plpgsql security definer as $$
declare me erp_users; begin me:=erp_auth_super(_token);
  insert into erp_platform(k,v) values('branding',_v) on conflict(k) do update set v=excluded.v;
  return json_build_object('ok',true); end $$;

drop function if exists erp_company_create(text,text,text,text,text);
create or replace function erp_company_create(_token text,_company text,_admin_username text,_admin_password text,_link text,_logo text default null)
returns json language plpgsql security definer as $$
declare me erp_users; cid uuid; slug text;
begin
  me := erp_auth_super(_token);
  if coalesce(trim(_company),'')='' or coalesce(trim(_admin_username),'')='' or coalesce(_admin_password,'')='' then raise exception 'MISSING'; end if;
  if exists(select 1 from erp_users where username=lower(trim(_admin_username))) then raise exception 'USERNAME_TAKEN'; end if;
  slug := nullif(regexp_replace(trim(coalesce(_link,'')),'[\s/?#&:]+','-','g'),'');
  if slug is not null and exists(select 1 from erp_companies where link=slug) then raise exception 'LINK_TAKEN'; end if;
  insert into erp_companies(name,link,logo) values(trim(_company),slug,nullif(_logo,'')) returning id into cid;
  insert into erp_users(company_id,username,pass_hash,name,role)
    values(cid,lower(trim(_admin_username)),crypt(_admin_password,gen_salt('bf')),trim(_admin_username),'owner');
  return json_build_object('id',cid,'name',trim(_company),'link',slug);
end $$;

create or replace function erp_companies_list(_token text)
returns json language plpgsql security definer stable as $$
declare me erp_users;
begin
  me := erp_auth_super(_token);
  return coalesce((select json_agg(json_build_object(
      'id',c.id,'name',c.name,'link',c.link,'logo',c.logo,
      'users',(select count(*) from erp_users u where u.company_id=c.id),
      'created_at',c.created_at) order by c.created_at desc) from erp_companies c),'[]'::json);
end $$;

drop function if exists erp_company_update(text,uuid,text,text);
create or replace function erp_company_update(_token text,_id uuid,_name text,_link text,_logo text default null)
returns json language plpgsql security definer as $$
declare me erp_users;
begin
  me := erp_auth_super(_token);
  update erp_companies set name=coalesce(nullif(trim(_name),''),name),
    link=nullif(regexp_replace(trim(coalesce(_link,'')),'[\s/?#&:]+','-','g'),''),
    logo=coalesce(nullif(_logo,''),logo) where id=_id;
  return json_build_object('ok',true);
end $$;

create or replace function erp_company_logo_set(_token text,_logo text)
returns json language plpgsql security definer as $$
declare me erp_users;
begin
  me := erp_auth(_token);
  if me.role not in ('owner','manager') then raise exception 'FORBIDDEN'; end if;
  update erp_companies set logo=nullif(_logo,'') where id=me.company_id;
  return json_build_object('ok',true);
end $$;

create or replace function erp_users_list(_token text)
returns json language plpgsql security definer stable as $$
declare me erp_users;
begin
  me := erp_auth(_token);
  return coalesce((select json_agg(json_build_object(
      'id',id,'username',username,'name',name,'role',role,'active',active) order by created_at)
    from erp_users where company_id = me.company_id),'[]'::json);
end $$;

create or replace function erp_user_save(_token text,_id uuid,_username text,_password text,_name text,_role text,_active boolean)
returns json language plpgsql security definer as $$
declare me erp_users; tid uuid; tgt erp_users;
begin
  me := erp_auth(_token);
  if me.role not in ('owner','manager') then raise exception 'FORBIDDEN'; end if;
  if _id is null then
    if coalesce(trim(_username),'')='' or coalesce(_password,'')='' then raise exception 'MISSING'; end if;
    if exists(select 1 from erp_users where username=lower(trim(_username))) then raise exception 'USERNAME_TAKEN'; end if;
    insert into erp_users(company_id,username,pass_hash,name,role,active)
      values(me.company_id, lower(trim(_username)), crypt(_password, gen_salt('bf')),
             coalesce(nullif(trim(_name),''),trim(_username)), coalesce(_role,'staff'), coalesce(_active,true))
      returning id into tid;
    return json_build_object('id',tid);
  else
    select * into tgt from erp_users where id=_id and company_id=me.company_id;
    if tgt.id is null then raise exception 'NOT_FOUND'; end if;
    if tgt.role='owner' and coalesce(_active,true)=false then raise exception 'FORBIDDEN'; end if;
    if _username is not null and lower(trim(_username))<>tgt.username
       and exists(select 1 from erp_users where username=lower(trim(_username))) then raise exception 'USERNAME_TAKEN'; end if;
    update erp_users set
      username = coalesce(nullif(lower(trim(_username)),''), username),
      name     = coalesce(nullif(trim(_name),''), name),
      role     = case when tgt.role='owner' then 'owner' else coalesce(_role, role) end,
      active   = coalesce(_active, active),
      pass_hash= case when _password is not null and _password<>'' then crypt(_password, gen_salt('bf')) else pass_hash end
      where id=_id;
    return json_build_object('id',_id);
  end if;
end $$;

create or replace function erp_user_delete(_token text,_id uuid)
returns json language plpgsql security definer as $$
declare me erp_users;
begin
  me := erp_auth(_token);
  if me.role not in ('owner','manager') then raise exception 'FORBIDDEN'; end if;
  if _id = me.id then raise exception 'CANT_DELETE_SELF'; end if;
  delete from erp_users where id=_id and company_id=me.company_id and role<>'owner';
  delete from erp_sessions where user_id=_id;
  return json_build_object('ok',true);
end $$;

create or replace function erp_list(_token text,_collection text)
returns json language plpgsql security definer stable as $$
declare me erp_users;
begin
  me := erp_auth(_token);
  return coalesce((select json_agg(json_build_object('id',id,'data',data,'updated_at',updated_at) order by updated_at desc)
    from erp_docs where company_id = me.company_id and collection = _collection),'[]'::json);
end $$;

create or replace function erp_changes(_token text,_since timestamptz)
returns json language plpgsql security definer stable as $$
declare me erp_users;
begin
  me := erp_auth(_token);
  return coalesce((select json_agg(json_build_object('collection',collection,'id',id,'data',data,'updated_at',updated_at) order by updated_at)
    from erp_docs where company_id = me.company_id and updated_at > coalesce(_since,'epoch'::timestamptz)),'[]'::json);
end $$;

create or replace function erp_put(_token text,_collection text,_id text,_data jsonb)
returns json language plpgsql security definer as $$
declare me erp_users; nid text;
begin
  me := erp_auth(_token);
  nid := coalesce(nullif(_id,''), encode(gen_random_bytes(8),'hex'));
  insert into erp_docs(company_id,collection,id,data,updated_at)
    values(me.company_id,_collection,nid,_data,now())
    on conflict(company_id,collection,id) do update set data=excluded.data, updated_at=now();
  return json_build_object('id',nid);
end $$;

create or replace function erp_del(_token text,_collection text,_id text)
returns json language plpgsql security definer as $$
declare me erp_users;
begin
  me := erp_auth(_token);
  delete from erp_docs where company_id=me.company_id and collection=_collection and id=_id;
  return json_build_object('ok',true);
end $$;

grant execute on function erp_super_exists()                                   to anon, authenticated;
grant execute on function erp_super_bootstrap(text,text)                       to anon, authenticated;
grant execute on function erp_super_login(text,text)                           to anon, authenticated;
grant execute on function erp_login(text,text)                                 to anon, authenticated;
grant execute on function erp_me(text)                                         to anon, authenticated;
grant execute on function erp_logout(text)                                     to anon, authenticated;
grant execute on function erp_company_brand(text)                              to anon, authenticated;
grant execute on function erp_platform_get()                                   to anon, authenticated;
grant execute on function erp_platform_set(text,jsonb)                         to anon, authenticated;
grant execute on function erp_company_create(text,text,text,text,text,text)     to anon, authenticated;
grant execute on function erp_companies_list(text)                             to anon, authenticated;
grant execute on function erp_company_update(text,uuid,text,text,text)          to anon, authenticated;
grant execute on function erp_company_logo_set(text,text)                      to anon, authenticated;
grant execute on function erp_users_list(text)                                 to anon, authenticated;
grant execute on function erp_user_save(text,uuid,text,text,text,text,boolean) to anon, authenticated;
grant execute on function erp_user_delete(text,uuid)                           to anon, authenticated;
grant execute on function erp_list(text,text)                                  to anon, authenticated;
grant execute on function erp_changes(text,timestamptz)                        to anon, authenticated;
grant execute on function erp_put(text,text,text,jsonb)                        to anon, authenticated;
grant execute on function erp_del(text,text,text)                             to anon, authenticated;

do $$ begin
  if exists(select 1 from pg_proc where proname='erp_bootstrap') then
    revoke execute on function erp_bootstrap(text,text,text) from anon, authenticated;
  end if;
end $$;


create or replace function erp_get_many(_token text,_collection text,_ids text[])
returns json language plpgsql security definer stable as $$
declare me erp_users;
begin
  me := erp_auth(_token);
  return coalesce((select json_agg(json_build_object('id',id,'data',data))
    from erp_docs where company_id=me.company_id and collection=_collection and id = any(_ids)),'[]'::json);
end $$;

create or replace function erp_put_many(_token text,_collection text,_rows jsonb)
returns json language plpgsql security definer as $$
declare me erp_users; r jsonb; nid text; ids text[] := '{}';
begin
  me := erp_auth(_token);
  for r in select * from jsonb_array_elements(_rows) loop
    nid := coalesce(nullif(r->>'id',''), encode(gen_random_bytes(8),'hex'));
    insert into erp_docs(company_id,collection,id,data,updated_at)
      values(me.company_id,_collection,nid,r->'data',now())
      on conflict(company_id,collection,id) do update set data=excluded.data, updated_at=now();
    ids := ids || nid;
  end loop;
  return to_json(ids);
end $$;

create or replace function erp_list(_token text,_collection text)
returns json language plpgsql security definer stable as $$
declare me erp_users;
begin
  me := erp_auth(_token);
  return coalesce((select json_agg(json_build_object('id',id,
      'data',case when _collection='product' then data - 'img' else data end,
      'updated_at',updated_at) order by updated_at desc)
    from erp_docs where company_id = me.company_id and collection = _collection),'[]'::json);
end $$;

grant execute on function erp_get_many(text,text,text[]) to anon, authenticated;
grant execute on function erp_put_many(text,text,jsonb)  to anon, authenticated;
grant execute on function erp_list(text,text)            to anon, authenticated;


create extension if not exists pgcrypto;

alter table erp_companies add column if not exists code int;
alter table erp_companies add column if not exists max_users int;
alter table erp_companies add column if not exists admin_pw text;
alter table erp_companies add column if not exists server_code text;
create unique index if not exists erp_companies_code_uniq on erp_companies(code) where code is not null;
create sequence if not exists erp_company_code_seq start 1001;

create table if not exists erp_srv_cfg (k text primary key, v text);
alter table erp_srv_cfg enable row level security;

create or replace function erp_my_code() returns text language sql security definer stable as $$
  select v from erp_srv_cfg where k='code' $$;

create or replace function erp_srv_ok(_secret text) returns void language plpgsql security definer stable as $$
begin
  if coalesce(_secret,'')='' or not exists(select 1 from erp_srv_cfg where k='secret' and v=_secret) then
    raise exception 'FORBIDDEN'; end if;
end $$;

create or replace function erp_company_here(_cid uuid) returns void language plpgsql security definer stable as $$
declare sc text; mc text;
begin
  if _cid is null then return; end if;
  select server_code into sc from erp_companies where id=_cid;
  mc := erp_my_code();
  if sc = 'MOVING' then raise exception 'MOVED'; end if;
  if sc is not null and mc is not null and sc<>mc then raise exception 'MOVED'; end if;
end $$;

create or replace function erp_auth(_token text)
returns erp_users language plpgsql security definer stable as $$
declare s erp_sessions; u erp_users;
begin
  select * into s from erp_sessions where token=_token and expires_at>now();
  if s.token is null then raise exception 'AUTH'; end if;
  select * into u from erp_users where id=s.user_id and active=true;
  if u.id is null then raise exception 'AUTH'; end if;
  perform erp_company_here(u.company_id);
  return u;
end $$;

create or replace function erp_login(_username text,_password text)
returns json language plpgsql security definer as $$
declare u erp_users; c erp_companies; tok text;
begin
  select * into u from erp_users where username=lower(trim(_username)) and active=true;
  if u.id is null or u.is_super or u.pass_hash<>crypt(_password,u.pass_hash) then raise exception 'BAD_CREDENTIALS'; end if;
  perform erp_company_here(u.company_id);
  select * into c from erp_companies where id=u.company_id;
  tok:=encode(gen_random_bytes(24),'hex');
  insert into erp_sessions(token,user_id,company_id) values(tok,u.id,u.company_id);
  return json_build_object('token',tok,'user',json_build_object('id',u.id,'company_id',u.company_id,'name',u.name,'role',u.role,'username',u.username,'is_super',false),
    'company',json_build_object('id',c.id,'name',c.name,'logo',c.logo,'link',c.link,'code',c.code));
end $$;

create or replace function erp_login2(_username text,_password text,_company uuid)
returns json language plpgsql security definer as $$
declare u erp_users; c erp_companies; tok text;
begin
  select * into u from erp_users where username=lower(trim(_username)) and active=true;
  if u.id is null or u.is_super or u.company_id is distinct from _company or u.pass_hash<>crypt(_password,u.pass_hash) then
    raise exception 'BAD_CREDENTIALS'; end if;
  perform erp_company_here(u.company_id);
  select * into c from erp_companies where id=u.company_id;
  tok:=encode(gen_random_bytes(24),'hex');
  insert into erp_sessions(token,user_id,company_id) values(tok,u.id,u.company_id);
  return json_build_object('token',tok,'user',json_build_object('id',u.id,'company_id',u.company_id,'name',u.name,'role',u.role,'username',u.username,'is_super',false),
    'company',json_build_object('id',c.id,'name',c.name,'logo',c.logo,'link',c.link,'code',c.code));
end $$;

create or replace function erp_me(_token text)
returns json language plpgsql security definer stable as $$
declare u erp_users; c erp_companies;
begin
  u := erp_auth(_token);
  if u.is_super then
    return json_build_object('user',json_build_object('id',u.id,'username',u.username,'name',u.name,'role',u.role,'is_super',true),'company',null);
  end if;
  select * into c from erp_companies where id=u.company_id;
  return json_build_object('user',json_build_object('id',u.id,'company_id',u.company_id,'name',u.name,'role',u.role,'username',u.username,'is_super',false),
    'company',json_build_object('id',c.id,'name',c.name,'logo',c.logo,'link',c.link,'code',c.code,'max_users',c.max_users));
end $$;

create or replace function erp_user_save(_token text,_id uuid,_username text,_password text,_name text,_role text,_active boolean)
returns json language plpgsql security definer as $$
declare me erp_users; tid uuid; tgt erp_users; mx int;
begin
  me := erp_auth(_token);
  if me.role not in ('owner','manager') then raise exception 'FORBIDDEN'; end if;
  if _id is null then
    if coalesce(trim(_username),'')='' or coalesce(_password,'')='' then raise exception 'MISSING'; end if;
    select max_users into mx from erp_companies where id=me.company_id;
    if mx is not null and mx>0 and (select count(*) from erp_users where company_id=me.company_id) >= mx then raise exception 'USER_LIMIT'; end if;
    if exists(select 1 from erp_users where username=lower(trim(_username))) then raise exception 'USERNAME_TAKEN'; end if;
    insert into erp_users(company_id,username,pass_hash,name,role,active)
      values(me.company_id, lower(trim(_username)), crypt(_password, gen_salt('bf')),
             coalesce(nullif(trim(_name),''),trim(_username)), coalesce(_role,'staff'), coalesce(_active,true))
      returning id into tid;
    return json_build_object('id',tid);
  else
    select * into tgt from erp_users where id=_id and company_id=me.company_id;
    if tgt.id is null then raise exception 'NOT_FOUND'; end if;
    if tgt.role='owner' and coalesce(_active,true)=false then raise exception 'FORBIDDEN'; end if;
    if _username is not null and lower(trim(_username))<>tgt.username
       and exists(select 1 from erp_users where username=lower(trim(_username))) then raise exception 'USERNAME_TAKEN'; end if;
    update erp_users set
      username = coalesce(nullif(lower(trim(_username)),''), username),
      name     = coalesce(nullif(trim(_name),''), name),
      role     = case when tgt.role='owner' then 'owner' else coalesce(_role, role) end,
      active   = coalesce(_active, active),
      pass_hash= case when _password is not null and _password<>'' then crypt(_password, gen_salt('bf')) else pass_hash end
      where id=_id;
    if tgt.role='owner' and _password is not null and _password<>'' then
      update erp_companies set admin_pw=_password where id=me.company_id; end if;
    return json_build_object('id',_id);
  end if;
end $$;

create or replace function erp_srv_info(_secret text)
returns json language plpgsql security definer stable as $$
begin
  perform erp_srv_ok(_secret);
  return json_build_object('code',erp_my_code(),'db_size',pg_database_size(current_database()),
    'docs_size',pg_total_relation_size('erp_docs'),
    'version',version(),
    'companies',coalesce((select json_agg(json_build_object('id',c.id,'name',c.name,'code',c.code,'server_code',c.server_code,
        'docs',coalesce(x.n,0),'bytes',coalesce(x.b,0),'images',coalesce(x.im,0)) order by c.code)
      from erp_companies c left join (select company_id, count(*) n, sum(pg_column_size(data))::bigint b,
          count(*) filter (where collection='pimg') im from erp_docs group by company_id) x on x.company_id=c.id),'[]'::json));
end $$;

create or replace function erp_srv_export(_secret text,_company uuid,_part text,_offset int default 0,_limit int default 200)
returns json language plpgsql security definer stable as $$
begin
  perform erp_srv_ok(_secret);
  if _part='company' then
    return (select row_to_json(c) from erp_companies c where id=_company);
  elsif _part='users' then
    return coalesce((select json_agg(row_to_json(u)) from erp_users u where company_id=_company),'[]'::json);
  elsif _part='count' then
    return json_build_object('docs',(select count(*) from erp_docs where company_id=_company),
      'users',(select count(*) from erp_users where company_id=_company));
  elsif _part='docs' then
    return coalesce((select json_agg(json_build_object('c',collection,'i',id,'d',data,'u',updated_at))
      from (select collection,id,data,updated_at from erp_docs where company_id=_company
            order by collection,id offset coalesce(_offset,0) limit coalesce(_limit,200)) t),'[]'::json);
  end if;
  raise exception 'BAD_PART';
end $$;

create or replace function erp_srv_import(_secret text,_company uuid,_part text,_rows jsonb)
returns json language plpgsql security definer as $$
declare r jsonb; n int := 0; cr erp_companies; ur erp_users;
begin
  perform erp_srv_ok(_secret);
  if _part='company' then
    cr := jsonb_populate_record(null::erp_companies, _rows);
    insert into erp_companies(id,name,created_at,link,logo,code,max_users,admin_pw,server_code)
      values(cr.id,cr.name,coalesce(cr.created_at,now()),cr.link,cr.logo,cr.code,cr.max_users,cr.admin_pw,cr.server_code)
      on conflict(id) do update set name=excluded.name,link=excluded.link,logo=excluded.logo,code=excluded.code,
        max_users=excluded.max_users,admin_pw=excluded.admin_pw,server_code=excluded.server_code;
    return json_build_object('ok',true);
  elsif _part='users' then
    for r in select * from jsonb_array_elements(_rows) loop
      ur := jsonb_populate_record(null::erp_users, r);
      delete from erp_users where username=ur.username and id<>ur.id;
      insert into erp_users(id,company_id,username,pass_hash,name,role,active,created_at,is_super)
        values(ur.id,_company,ur.username,ur.pass_hash,ur.name,ur.role,coalesce(ur.active,true),coalesce(ur.created_at,now()),false)
        on conflict(id) do update set company_id=excluded.company_id,username=excluded.username,pass_hash=excluded.pass_hash,
          name=excluded.name,role=excluded.role,active=excluded.active;
      n := n+1;
    end loop;
    delete from erp_users where company_id=_company and not (id::text in (select e->>'id' from jsonb_array_elements(_rows) e));
    return json_build_object('ok',true,'n',n);
  elsif _part='wipe' then
    delete from erp_docs where company_id=_company;
    return json_build_object('ok',true);
  elsif _part='docs' then
    insert into erp_docs(company_id,collection,id,data,updated_at)
      select _company, e->>'c', e->>'i', e->'d', coalesce((e->>'u')::timestamptz, now()) from jsonb_array_elements(_rows) e
      on conflict(company_id,collection,id) do update set data=excluded.data, updated_at=excluded.updated_at;
    get diagnostics n = row_count;
    return json_build_object('ok',true,'n',n);
  elsif _part='setcode' then
    update erp_companies set server_code=nullif(_rows->>'code','') where id=_company;
    if (_rows->>'code') is not null and (_rows->>'code') is distinct from erp_my_code() then
      delete from erp_sessions where company_id=_company; end if;
    return json_build_object('ok',true);
  elsif _part='purge' then
    delete from erp_docs where company_id=_company;
    delete from erp_sessions where company_id=_company;
    return json_build_object('ok',true);
  elsif _part='adminpw' then
    update erp_users set pass_hash=crypt(_rows->>'pw',gen_salt('bf')) where company_id=_company and role='owner';
    update erp_companies set admin_pw=_rows->>'pw' where id=_company;
    return json_build_object('ok',true);
  elsif _part='meta' then
    update erp_companies set name=coalesce(nullif(_rows->>'name',''),name), link=coalesce(_rows->>'link',link),
      logo=coalesce(nullif(_rows->>'logo',''),logo),
      max_users=case when _rows ? 'max_users' then nullif(_rows->>'max_users','')::int else max_users end
      where id=_company;
    return json_build_object('ok',true);
  end if;
  raise exception 'BAD_PART';
end $$;

revoke execute on function erp_auth(text) from public, anon, authenticated;
revoke execute on function erp_my_code() from public, anon, authenticated;
revoke execute on function erp_srv_ok(text) from public, anon, authenticated;
revoke execute on function erp_company_here(uuid) from public, anon, authenticated;
grant execute on function erp_login(text,text)                         to anon, authenticated;
grant execute on function erp_login2(text,text,uuid)                   to anon, authenticated;
grant execute on function erp_me(text)                                 to anon, authenticated;
grant execute on function erp_user_save(text,uuid,text,text,text,text,boolean) to anon, authenticated;
grant execute on function erp_srv_info(text)                           to anon, authenticated;
grant execute on function erp_srv_export(text,uuid,text,int,int)       to anon, authenticated;
grant execute on function erp_srv_import(text,uuid,text,jsonb)         to anon, authenticated;

select 'server_schema_ok' as status;

-- ===== POS edge servers (replica of one company on a local POS server). Safe to re-run =====
create table if not exists erp_replicas (company_id uuid primary key, branch_id text, main_code text, created_at timestamptz not null default now());
alter table erp_replicas enable row level security;

create or replace function erp_company_here(_cid uuid) returns void language plpgsql security definer stable as $$
declare sc text; mc text;
begin
  if _cid is null then return; end if;
  if exists(select 1 from erp_replicas where company_id=_cid) then return; end if;
  select server_code into sc from erp_companies where id=_cid;
  mc := erp_my_code();
  if sc = 'MOVING' then raise exception 'MOVED'; end if;
  if sc is not null and mc is not null and sc<>mc then raise exception 'MOVED'; end if;
end $$;

create or replace function erp_srv_replica(_secret text,_company uuid,_op text,_rows jsonb default '{}'::jsonb)
returns json language plpgsql security definer as $$
declare r jsonb; n int := 0;
begin
  perform erp_srv_ok(_secret);
  if _op='set' then
    insert into erp_replicas(company_id,branch_id,main_code) values(_company,_rows->>'branch',_rows->>'main')
      on conflict(company_id) do update set branch_id=excluded.branch_id, main_code=excluded.main_code;
    return json_build_object('ok',true);
  elsif _op='get' then
    return (select row_to_json(x) from erp_replicas x where company_id=_company);
  elsif _op='drop' then
    delete from erp_docs where company_id=_company;
    delete from erp_sessions where company_id=_company;
    delete from erp_replicas where company_id=_company;
    if not exists(select 1 from erp_companies where id=_company and server_code=erp_my_code()) then
      delete from erp_users where company_id=_company;
      delete from erp_companies where id=_company;
    end if;
    return json_build_object('ok',true);
  elsif _op='docs' then
    return coalesce((select json_agg(json_build_object('id',id,'data',data,'updated_at',updated_at))
      from erp_docs where company_id=_company and collection=_rows->>'col'),'[]'::json);
  elsif _op='kvput' then
    insert into erp_docs(company_id,collection,id,data,updated_at) values(_company,'kv',_rows->>'k',jsonb_build_object('v',_rows->'v'),now())
      on conflict(company_id,collection,id) do update set data=excluded.data, updated_at=now();
    return json_build_object('ok',true);
  end if;
  raise exception 'BAD_PART';
end $$;
grant execute on function erp_srv_replica(text,uuid,text,jsonb) to anon, authenticated;

-- ===== Company public website (read-only public API, only when published). Safe to re-run =====
create or replace function erp_site_ok(_company uuid,_token text) returns jsonb language plpgsql security definer stable as $$
declare w jsonb;
begin
  select data->'v' into w from erp_docs where company_id=_company and collection='kv' and id='website';
  if w is not null and coalesce(w->>'published','')='true' then return w; end if;
  if _token is not null and exists(select 1 from erp_sessions s join erp_users u on u.id=s.user_id
      where s.token=_token and s.expires_at>now() and u.company_id=_company) then return coalesce(w,'{}'::jsonb); end if;
  return null;
end $$;

create or replace function erp_site_get(_company uuid,_token text default null) returns json language plpgsql security definer stable as $$
declare w jsonb; c erp_companies;
begin
  w := erp_site_ok(_company,_token);
  if w is null then return json_build_object('published',false); end if;
  select * into c from erp_companies where id=_company;
  return json_build_object('published',true,'site',w,'company',json_build_object('name',c.name,'logo',c.logo,'link',c.link),
    'tax',(select data->'v' from erp_docs where company_id=_company and collection='kv' and id='tax'),
    'cur',(select data->'v' from erp_docs where company_id=_company and collection='kv' and id='currency'),
    'cats',(select coalesce(json_agg(json_build_object('c',cat,'n',n) order by cat),'[]'::json) from (
        select data->>'category' cat, count(*) n from erp_docs where company_id=_company and collection='product'
          and coalesce(data->>'active','true')<>'false' and coalesce(data->>'raw','false')<>'true' and coalesce(data->>'kind','sale') in ('sale','service')
          and coalesce(data->>'web','')<>'hide' and coalesce(data->>'category','')<>''
          and not (coalesce(w->'hideCats','[]'::jsonb) ? (data->>'category')) group by 1) x),
    'branches',case when coalesce(w->>'showBranches','')='true' then (select coalesce(json_agg(json_build_object('name',data->>'name','address',data->>'address','phone',data->>'phone','city',data->>'city')),'[]'::json)
        from erp_docs where company_id=_company and collection='branch') else '[]'::json end);
end $$;

create or replace function erp_site_products(_company uuid,_q text,_cat text,_ids text[],_offset int,_limit int,_token text default null)
returns json language plpgsql security definer stable as $$
declare w jsonb;
begin
  w := erp_site_ok(_company,_token);
  if w is null or coalesce(w->>'showProducts','true')='false' then return '[]'::json; end if;
  return coalesce((select json_agg(json_build_object('id',id,'name',data->>'name','price',data->'price','cat',data->>'category','brand',data->>'brand',
      'unit',data->>'unit','sku',data->>'sku','img',coalesce(data->>'hasImg','')='true' or (data ? 'img'),'tx',coalesce(data->>'taxable','true')<>'false',
      'av',coalesce(data->>'track','true')='false' or coalesce((data->>'stock')::numeric,0)>0,'desc',data->>'webDesc') order by o)
    from (select id,data,row_number() over (order by data->>'name') o from erp_docs where company_id=_company and collection='product'
      and coalesce(data->>'active','true')<>'false' and coalesce(data->>'raw','false')<>'true' and coalesce(data->>'kind','sale') in ('sale','service')
      and coalesce(data->>'web','')<>'hide' and not (coalesce(w->'hideCats','[]'::jsonb) ? coalesce(data->>'category',''))
      and (_ids is null or id = any(_ids))
      and (coalesce(_q,'')='' or data->>'name' ilike '%'||_q||'%' or data->>'sku'=_q)
      and (coalesce(_cat,'')='' or data->>'category'=_cat)
      and (coalesce(w->>'hideOut','')<>'true' or coalesce(data->>'track','true')='false' or coalesce((data->>'stock')::numeric,0)>0)
      order by data->>'name' offset coalesce(_offset,0) limit least(coalesce(_limit,24),60)) t),'[]'::json);
end $$;

create or replace function erp_site_imgs(_company uuid,_ids text[],_token text default null) returns json language plpgsql security definer stable as $$
begin
  if erp_site_ok(_company,_token) is null then return '[]'::json; end if;
  return coalesce((select json_agg(json_build_object('id',p.id,'img',coalesce(i.data->>'img',p.data->>'img'))) from erp_docs p
     left join erp_docs i on i.company_id=p.company_id and i.collection='pimg' and i.id=p.id
     where p.company_id=_company and p.collection='product' and p.id = any(_ids[1:60]) and coalesce(p.data->>'web','')<>'hide'),'[]'::json);
end $$;
revoke execute on function erp_site_ok(uuid,text) from public, anon, authenticated;
grant execute on function erp_site_get(uuid,text) to anon, authenticated;
grant execute on function erp_site_products(uuid,text,text,text[],int,int,text) to anon, authenticated;
grant execute on function erp_site_imgs(uuid,text[],text) to anon, authenticated;

-- ===== Website v2: accounts, orders, coupons, shipping, offers, banners, analytics. Safe to re-run =====
create or replace function erp_jinc(j jsonb,k1 text,k2 text,n numeric) returns jsonb language sql immutable as $$
  select case when k2 is null then jsonb_set(coalesce(j,'{}'::jsonb),array[k1],to_jsonb(coalesce((j->>k1)::numeric,0)+n),true)
  else jsonb_set(jsonb_set(coalesce(j,'{}'::jsonb),array[k1],coalesce(j->k1,'{}'::jsonb),true),array[k1,k2],to_jsonb(coalesce((j->k1->>k2)::numeric,0)+n),true) end $$;
create or replace function erp_site_doc(_company uuid,_col text,_id text) returns jsonb language sql security definer stable as $$
  select data from erp_docs where company_id=_company and collection=_col and id=_id $$;
create or replace function erp_site_put(_company uuid,_col text,_id text,_d jsonb) returns void language sql security definer as $$
  insert into erp_docs(company_id,collection,id,data,updated_at) values(_company,_col,_id,_d,now())
  on conflict(company_id,collection,id) do update set data=excluded.data, updated_at=now() $$;
create or replace function erp_site_today() returns text language sql stable as $$ select to_char(now() at time zone 'Asia/Riyadh','YYYY-MM-DD') $$;
-- product view for the site: price list / offers / availability come from the cache built in the app (kv webcache)
create or replace function erp_site_items(_company uuid,_w jsonb) returns table(id text,d jsonb,price numeric,oldp numeric,offer text,qty numeric) language sql security definer stable as $$
  with c as (select coalesce(erp_site_doc(_company,'kv','webcache')->'v','{}'::jsonb) v)
  select p.id,p.data,
    coalesce((c.v->'price'->>p.id)::numeric,(p.data->>'price')::numeric,0),
    (c.v->'old'->>p.id)::numeric, c.v->'offer'->>p.id,
    case when coalesce(p.data->>'track','true')='false' or coalesce(p.data->>'kind','sale')='service' then 999999
      else coalesce((c.v->'qty'->>p.id)::numeric,(p.data->>'stock')::numeric,0) end
  from erp_docs p, c where p.company_id=_company and p.collection='product'
    and coalesce(p.data->>'active','true')<>'false' and coalesce(p.data->>'raw','false')<>'true' and coalesce(p.data->>'kind','sale') in ('sale','service')
    and coalesce(p.data->>'web','')<>'hide' and not (coalesce(_w->'hideCats','[]'::jsonb) ? coalesce(p.data->>'category','')) $$;

create or replace function erp_site_get2(_company uuid,_token text default null) returns json language plpgsql security definer stable as $$
declare w jsonb; c erp_companies; td text := erp_site_today();
begin
  w := erp_site_ok(_company,_token);
  if w is null then return json_build_object('published',false); end if;
  select * into c from erp_companies where id=_company;
  return json_build_object('published',true,'company',json_build_object('name',c.name,'logo',c.logo,'link',c.link),
    'site',(w - 'coupons') || jsonb_build_object(
       'banners',(select coalesce(jsonb_agg(b),'[]'::jsonb) from jsonb_array_elements(coalesce(w->'banners','[]'::jsonb)) b where coalesce(b->>'active','true')<>'false' and coalesce(b->>'from','')<=td and (coalesce(b->>'to','')='' or b->>'to'>=td)),
       'offers',(select coalesce(jsonb_agg(o - 'ids'),'[]'::jsonb) from jsonb_array_elements(coalesce(w->'offers','[]'::jsonb)) o where coalesce(o->>'active','true')<>'false' and coalesce(o->>'from','')<=td and (coalesce(o->>'to','')='' or o->>'to'>=td)),
       'hasCoupons',exists(select 1 from jsonb_array_elements(coalesce(w->'coupons','[]'::jsonb)) x where coalesce(x->>'active','true')<>'false')),
    'tax',(select data->'v' from erp_docs where company_id=_company and collection='kv' and id='tax'),
    'cur',(select data->'v' from erp_docs where company_id=_company and collection='kv' and id='currency'),
    'cats',(select coalesce(json_agg(json_build_object('c',cat,'n',n)),'[]'::json) from (select d->>'category' cat,count(*) n from erp_site_items(_company,w) where coalesce(d->>'category','')<>'' group by 1) x),
    'brands',(select coalesce(json_agg(json_build_object('b',br,'n',n) order by n desc),'[]'::json) from (select d->>'brand' br,count(*) n from erp_site_items(_company,w) where coalesce(d->>'brand','')<>'' group by 1) x),
    'branches',case when coalesce(w->>'showBranches','')='true' then (select coalesce(json_agg(json_build_object('name',data->>'name','address',data->>'address','phone',data->>'phone','city',data->>'city')),'[]'::json) from erp_docs where company_id=_company and collection='branch') else '[]'::json end);
end $$;

create or replace function erp_site_list(_company uuid,_p jsonb,_token text default null) returns json language plpgsql security definer stable as $$
declare w jsonb; q text := nullif(_p->>'q',''); lim int := least(coalesce((_p->>'lim')::int,24),60); total int; rows json; ids text[];
begin
  w := erp_site_ok(_company,_token);
  if w is null or coalesce(w->>'showProducts','true')='false' then return json_build_object('total',0,'items','[]'::json); end if;
  if _p ? 'ids' then ids := array(select jsonb_array_elements_text(_p->'ids')); end if;
  if nullif(_p->>'offer','') is not null then
    ids := array(select jsonb_array_elements_text(coalesce((select o->'ids' from jsonb_array_elements(coalesce(w->'offers','[]'::jsonb)) o where o->>'id'=_p->>'offer' limit 1),'[]'::jsonb)));
  end if;
  with f as (select * from erp_site_items(_company,w) i where (ids is null or i.id=any(ids))
      and (q is null or i.d->>'name' ilike '%'||q||'%' or i.d->>'sku'=q or i.d->>'brand' ilike '%'||q||'%')
      and (coalesce(_p->>'cat','')='' or i.d->>'category'=_p->>'cat') and (coalesce(_p->>'brand','')='' or i.d->>'brand'=_p->>'brand')
      and (coalesce(w->>'hideOut','')<>'true' or i.qty>0)
      and (coalesce(_p->>'avail','')<>'true' or i.qty>0)
      and (coalesce(_p->>'deals','')<>'true' or i.oldp is not null))
  select count(*)::int,(select coalesce(json_agg(json_build_object('id',id,'name',d->>'name','price',price,'old',oldp,'offer',offer,'cat',d->>'category','brand',d->>'brand','unit',d->>'unit','sku',d->>'sku',
        'img',coalesce(d->>'hasImg','')='true' or (d ? 'img'),'tx',coalesce(d->>'taxable','true')<>'false','q',case when coalesce(w->>'showQty','')='true' then least(qty,9999) else null end,
        'av',qty>0,'low',qty>0 and qty<=coalesce((w->>'lowQty')::numeric,3),'desc',d->>'webDesc')),'[]'::json) from (select * from f
        order by case when _p->>'sort'='pa' then price end asc, case when _p->>'sort'='pd' then price end desc, case when _p->>'sort'='new' then d->>'_c' end desc, (qty>0) desc, d->>'name'
        offset coalesce((_p->>'off')::int,0) limit lim) t)
    into total, rows from f;
  return json_build_object('total',total,'items',rows);
end $$;

-- ---- customer accounts ----
create or replace function erp_site_norm(m text) returns text language sql immutable as $$
  select case when x like '966%' then '0'||substr(x,4) when length(x)=9 and x like '5%' then '0'||x else x end from (select regexp_replace(coalesce(m,''),'[^0-9]','','g') x) t $$;
create or replace function erp_site_sess(_company uuid,_c text) returns json language plpgsql security definer as $$
declare tok text := encode(gen_random_bytes(24),'hex'); u jsonb;
begin
  perform erp_site_put(_company,'websess',tok,jsonb_build_object('c',_c,'exp',extract(epoch from now()+interval '90 days')));
  u := erp_site_doc(_company,'webcust',_c);
  return json_build_object('token',tok,'name',u->>'name','mobile',_c,'email',u->>'email');
end $$;
create or replace function erp_site_auth(_company uuid,_tok text) returns text language plpgsql security definer stable as $$
declare s jsonb;
begin
  s := erp_site_doc(_company,'websess',coalesce(_tok,''));
  if s is null or (s->>'exp')::numeric < extract(epoch from now()) then raise exception 'SITE_AUTH'; end if;
  return s->>'c';
end $$;
create or replace function erp_site_reg(_company uuid,_name text,_mobile text,_email text,_pass text) returns json language plpgsql security definer as $$
declare m text := erp_site_norm(_mobile);
begin
  if erp_site_ok(_company,null) is null then raise exception 'SITE_CLOSED'; end if;
  if m !~ '^05[0-9]{8}$' then raise exception 'BAD_MOBILE'; end if;
  if length(coalesce(_pass,''))<6 or coalesce(trim(_name),'')='' then raise exception 'MISSING'; end if;
  if erp_site_doc(_company,'webcust',m) is not null then raise exception 'EXISTS'; end if;
  perform erp_site_put(_company,'webcust',m,jsonb_build_object('name',trim(_name),'mobile',m,'email',trim(coalesce(_email,'')),'ph',crypt(_pass,gen_salt('bf')),'at',extract(epoch from now())*1000,'orders',0));
  perform erp_site_put(_company,'webstat',erp_site_today(),erp_jinc(erp_site_doc(_company,'webstat',erp_site_today()),'regs',null,1));
  return erp_site_sess(_company,m);
end $$;
create or replace function erp_site_login(_company uuid,_mobile text,_pass text) returns json language plpgsql security definer as $$
declare m text := erp_site_norm(_mobile); u jsonb;
begin
  if erp_site_ok(_company,null) is null then raise exception 'SITE_CLOSED'; end if;
  u := erp_site_doc(_company,'webcust',m);
  if u is null or u->>'ph' <> crypt(coalesce(_pass,''),u->>'ph') or coalesce(u->>'blocked','')='true' then raise exception 'BAD_CREDENTIALS'; end if;
  return erp_site_sess(_company,m);
end $$;
create or replace function erp_site_me(_company uuid,_tok text) returns json language plpgsql security definer stable as $$
declare m text := erp_site_auth(_company,_tok); u jsonb := erp_site_doc(_company,'webcust',m);
begin
  return json_build_object('name',u->>'name','mobile',m,'email',u->>'email','address',u->'address',
    'orders',(select coalesce(json_agg(json_build_object('no',data->>'no','at',data->'at','total',data->'total','status',data->>'status','track',data->>'track','carrier',data->>'carrier','items',jsonb_array_length(coalesce(data->'items','[]'::jsonb))) order by data->>'at' desc),'[]'::json)
       from erp_docs where company_id=_company and collection='weborder' and data->>'cust'=m));
end $$;
-- ---- carts (abandoned cart tracking), notify-me, coupons ----
create or replace function erp_site_cart(_company uuid,_tok text,_items jsonb) returns json language plpgsql security definer as $$
declare m text := erp_site_auth(_company,_tok); u jsonb := erp_site_doc(_company,'webcust',m);
begin
  perform erp_site_put(_company,'webcart',m,jsonb_build_object('cust',m,'name',u->>'name','items',coalesce(_items,'[]'::jsonb),'at',extract(epoch from now())*1000,'converted',false));
  return json_build_object('ok',true);
end $$;
create or replace function erp_site_notify(_company uuid,_tok text,_pid text) returns json language plpgsql security definer as $$
declare m text := erp_site_auth(_company,_tok); u jsonb := erp_site_doc(_company,'webcust',m); p jsonb := erp_site_doc(_company,'product',_pid);
begin
  if p is null then raise exception 'NOT_FOUND'; end if;
  perform erp_site_put(_company,'webnotify',_pid||':'||m,jsonb_build_object('pid',_pid,'pname',p->>'name','cust',m,'name',u->>'name','at',extract(epoch from now())*1000,'done',false));
  return json_build_object('ok',true);
end $$;
create or replace function erp_site_coupon_calc(_company uuid,_w jsonb,_code text,_sub numeric,_cust text) returns jsonb language plpgsql security definer stable as $$
declare c jsonb; used int; d numeric; td text := erp_site_today();
begin
  if coalesce(trim(_code),'')='' then return null; end if;
  select x into c from jsonb_array_elements(coalesce(_w->'coupons','[]'::jsonb)) x where upper(x->>'code')=upper(trim(_code)) limit 1;
  if c is null or not coalesce(c->>'active','true')<>'false' then raise exception 'COUPON_INVALID'; end if;
  if coalesce(c->>'from','')>td or (coalesce(c->>'to','')<>'' and c->>'to'<td) then raise exception 'COUPON_EXPIRED'; end if;
  if _sub < coalesce((c->>'min')::numeric,0) then raise exception 'COUPON_MIN:%',c->>'min'; end if;
  select count(*) into used from erp_docs where company_id=_company and collection='weborder' and upper(data->>'coupon')=upper(c->>'code') and coalesce(data->>'status','')<>'cancelled';
  if coalesce((c->>'max')::int,0)>0 and used>=(c->>'max')::int then raise exception 'COUPON_USED_UP'; end if;
  if coalesce(c->>'once','')='true' and _cust is not null and exists(select 1 from erp_docs where company_id=_company and collection='weborder' and upper(data->>'coupon')=upper(c->>'code') and data->>'cust'=_cust and coalesce(data->>'status','')<>'cancelled') then raise exception 'COUPON_USED_UP'; end if;
  d := case when c->>'type'='p' then round(_sub*coalesce((c->>'value')::numeric,0)/100,2) else coalesce((c->>'value')::numeric,0) end;
  if coalesce((c->>'cap')::numeric,0)>0 then d := least(d,(c->>'cap')::numeric); end if;
  return jsonb_build_object('code',c->>'code','disc',least(d,_sub),'freeShip',coalesce(c->>'freeShip','')='true');
end $$;
create or replace function erp_site_coupon(_company uuid,_code text,_sub numeric) returns json language plpgsql security definer stable as $$
declare w jsonb := erp_site_ok(_company,null);
begin
  if w is null then raise exception 'SITE_CLOSED'; end if;
  return erp_site_coupon_calc(_company,w,_code,_sub,null);
end $$;
-- ---- place order (prices, stock, shipping and coupon recomputed on the server) ----
create or replace function erp_site_order(_company uuid,_tok text,_o jsonb) returns json language plpgsql security definer as $$
declare w jsonb; m text; u jsonb; it jsonb; r record; items jsonb := '[]'::jsonb; sub numeric := 0; vat numeric := 0; tax numeric; cp jsonb; disc numeric := 0;
  z jsonb; fee numeric := 0; no text; n int; tot numeric; pay text := coalesce(_o->>'pay','cod'); st jsonb; td text := erp_site_today();
begin
  w := erp_site_ok(_company,null); if w is null then raise exception 'SITE_CLOSED'; end if;
  m := erp_site_auth(_company,_tok); u := erp_site_doc(_company,'webcust',m);
  tax := coalesce((select (data->>'v')::numeric from erp_docs where company_id=_company and collection='kv' and id='tax'),0);
  for it in select * from jsonb_array_elements(coalesce(_o->'items','[]'::jsonb)) loop
    select * into r from erp_site_items(_company,w) i where i.id=it->>'id';
    if r.id is null then raise exception 'ITEM_GONE:%',it->>'id'; end if;
    if coalesce((it->>'q')::numeric,0)<=0 then continue; end if;
    if coalesce(w->>'backorder','')<>'true' and r.qty < (it->>'q')::numeric then raise exception 'NO_STOCK:%',r.d->>'name'; end if;
    items := items || jsonb_build_object('productId',r.id,'name',r.d->>'name','sku',r.d->>'sku','qty',(it->>'q')::numeric,'price',r.price,'taxable',coalesce(r.d->>'taxable','true')<>'false','offer',r.offer);
    sub := sub + r.price*(it->>'q')::numeric;
  end loop;
  if jsonb_array_length(items)=0 then raise exception 'EMPTY'; end if;
  if sub < coalesce((w->'ship'->>'minOrder')::numeric,0) then raise exception 'MIN_ORDER:%',w->'ship'->>'minOrder'; end if;
  cp := erp_site_coupon_calc(_company,w,_o->>'coupon',sub,m); if cp is not null then disc := (cp->>'disc')::numeric; end if;
  if coalesce(_o->>'method','delivery')='pickup' then fee := 0;
  else
    select x into z from jsonb_array_elements(coalesce(w->'ship'->'zones','[]'::jsonb)) x where x->>'name'=_o->>'zone' limit 1;
    if z is null and jsonb_array_length(coalesce(w->'ship'->'zones','[]'::jsonb))>0 then raise exception 'BAD_ZONE'; end if;
    fee := coalesce((z->>'fee')::numeric,0);
    if coalesce((w->'ship'->>'freeOver')::numeric,0)>0 and sub-disc >= (w->'ship'->>'freeOver')::numeric then fee := 0; end if;
    if cp is not null and (cp->>'freeShip'='true') then fee := 0; end if;
  end if;
  select coalesce(sum(case when (x->>'taxable'='true') then (x->>'price')::numeric*(x->>'qty')::numeric else 0 end),0) into vat from jsonb_array_elements(items) x;
  vat := round(((vat*(case when sub>0 then (sub-disc)/sub else 1 end)) + fee) * tax/100,2);
  tot := round(sub-disc+fee+vat,2);
  select count(*)+1 into n from erp_docs where company_id=_company and collection='weborder';
  no := 'W-'||lpad(n::text,5,'0');
  perform erp_site_put(_company,'weborder',no,jsonb_build_object('no',no,'cust',m,'name',u->>'name','mobile',m,'email',u->>'email','items',items,'sub',sub,'disc',disc,'coupon',cp->>'code',
    'method',coalesce(_o->>'method','delivery'),'zone',_o->>'zone','address',_o->'address','shipFee',fee,'vat',vat,'total',tot,'pay',pay,'note',_o->>'note','branch',_o->>'branch',
    'status',case when pay in ('cod','bank','pickup') then 'new' else 'pending_pay' end,'at',extract(epoch from now())*1000,'log',jsonb_build_array(jsonb_build_object('s','new','at',extract(epoch from now())*1000))));
  perform erp_site_put(_company,'webcust',m,u || jsonb_build_object('orders',coalesce((u->>'orders')::int,0)+1,'address',_o->'address','lastOrder',extract(epoch from now())*1000));
  update erp_docs set data=data||'{"converted":true}'::jsonb where company_id=_company and collection='webcart' and id=m;
  st := erp_site_doc(_company,'webstat',td); st := erp_jinc(st,'orders',null,1); st := erp_jinc(st,'revenue',null,tot);
  for it in select * from jsonb_array_elements(items) loop st := erp_jinc(st,'bought',it->>'productId',(it->>'qty')::numeric); end loop;
  perform erp_site_put(_company,'webstat',td,st);
  return json_build_object('no',no,'total',tot,'sub',sub,'disc',disc,'shipFee',fee,'vat',vat,'pay',pay);
end $$;
-- ---- analytics events (batched from the site) ----
create or replace function erp_site_track(_company uuid,_e jsonb) returns json language plpgsql security definer as $$
declare st jsonb; td text := erp_site_today(); x text; n int := 0;
begin
  if erp_site_ok(_company,null) is null then return json_build_object('ok',false); end if;
  st := erp_site_doc(_company,'webstat',td);
  if coalesce(_e->>'visit','')='true' then st := erp_jinc(st,'visits',null,1); if coalesce(_e->>'newVisitor','')='true' then st := erp_jinc(st,'uniq',null,1); end if; end if;
  for x in select jsonb_array_elements_text(coalesce(_e->'impr','[]'::jsonb)) loop n:=n+1; exit when n>120; st := erp_jinc(st,'impr',x,1); end loop;
  for x in select jsonb_array_elements_text(coalesce(_e->'view','[]'::jsonb)) loop st := erp_jinc(st,'views',x,1); end loop;
  for x in select jsonb_array_elements_text(coalesce(_e->'cart','[]'::jsonb)) loop st := erp_jinc(st,'cart',x,1); end loop;
  for x in select jsonb_array_elements_text(coalesce(_e->'search','[]'::jsonb)) loop st := erp_jinc(st,'search',left(lower(x),40),1); end loop;
  for x in select jsonb_array_elements_text(coalesce(_e->'banner','[]'::jsonb)) loop st := erp_jinc(st,'banner',left(x,40),1); end loop;
  if coalesce(_e->>'checkout','')='true' then st := erp_jinc(st,'checkouts',null,1); end if;
  perform erp_site_put(_company,'webstat',td,st);
  return json_build_object('ok',true);
end $$;
revoke execute on function erp_site_doc(uuid,text,text) from public, anon, authenticated;
revoke execute on function erp_site_put(uuid,text,text,jsonb) from public, anon, authenticated;
revoke execute on function erp_site_items(uuid,jsonb) from public, anon, authenticated;
revoke execute on function erp_site_auth(uuid,text) from public, anon, authenticated;
revoke execute on function erp_site_sess(uuid,text) from public, anon, authenticated;
revoke execute on function erp_site_coupon_calc(uuid,jsonb,text,numeric,text) from public, anon, authenticated;
grant execute on function erp_site_get2(uuid,text) to anon, authenticated;
grant execute on function erp_site_list(uuid,jsonb,text) to anon, authenticated;
grant execute on function erp_site_reg(uuid,text,text,text,text) to anon, authenticated;
grant execute on function erp_site_login(uuid,text,text) to anon, authenticated;
grant execute on function erp_site_me(uuid,text) to anon, authenticated;
grant execute on function erp_site_cart(uuid,text,jsonb) to anon, authenticated;
grant execute on function erp_site_notify(uuid,text,text) to anon, authenticated;
grant execute on function erp_site_coupon(uuid,text,numeric) to anon, authenticated;
grant execute on function erp_site_order(uuid,text,jsonb) to anon, authenticated;
grant execute on function erp_site_track(uuid,jsonb) to anon, authenticated;
-- ===== server health (authorised by the server secret) =====
create or replace function erp_srv_health(_secret text) returns json language plpgsql security definer stable as $$
begin
  perform erp_srv_ok(_secret);
  return json_build_object('code',erp_my_code(),'now',now(),'db_size',pg_database_size(current_database()),'docs',(select count(*) from erp_docs),
    'sessions',(select count(*) from erp_sessions where expires_at>now()),'version',split_part(version(),' ',2),
    'companies',(select coalesce(json_agg(json_build_object('id',c.id,'name',c.name,'code',c.code,'home',c.server_code,'replica',r.branch_id is not null or r.company_id is not null,'branch',r.branch_id,
        'docs',(select count(*) from erp_docs d where d.company_id=c.id),'queue',(select count(*) from erp_docs d where d.company_id=c.id and d.collection='syncq'))),'[]'::json)
      from erp_companies c left join erp_replicas r on r.company_id=c.id));
end $$;
grant execute on function erp_srv_health(text) to anon, authenticated;

-- ===== website v3: social proof, first-order discount, site categories, favorites, geo analytics, campaigns, cancel =====
create or replace function erp_site_nz(t text) returns text language sql immutable as $$
  select translate(lower(coalesce(t,'')),chr(1571)||chr(1573)||chr(1570)||chr(1577)||chr(1609)||chr(1600),chr(1575)||chr(1575)||chr(1575)||chr(1607)||chr(1610)) $$;
create or replace function erp_site_sum(_company uuid,_key text,_days int) returns jsonb language sql security definer stable as $$
  select coalesce(jsonb_object_agg(k,s),'{}'::jsonb) from (
    select e.k,sum(e.v::numeric) s from erp_docs d, jsonb_each_text(coalesce(d.data->_key,'{}'::jsonb)) e(k,v)
    where d.company_id=_company and d.collection='webstat' and d.id>=to_char((now() at time zone 'Asia/Riyadh')::date-(_days-1),'YYYY-MM-DD')
    group by e.k) x $$;
create or replace function erp_site_live(_company uuid,_pid text) returns void language plpgsql security definer as $$
declare d jsonb; t numeric := floor(extract(epoch from now())); a jsonb;
begin
  if erp_site_doc(_company,'product',_pid) is null then return; end if;
  d := erp_site_doc(_company,'weblive',_pid);
  select coalesce(jsonb_agg(x),'[]'::jsonb) into a from (select x from jsonb_array_elements(coalesce(d->'t','[]'::jsonb)) x
    where (x#>>'{}')::numeric > t-1800 order by (x#>>'{}')::numeric desc limit 40) z;
  perform erp_site_put(_company,'weblive',_pid,jsonb_build_object('t',a || to_jsonb(t)));
end $$;

create or replace function erp_site_get2(_company uuid,_token text default null) returns json language plpgsql security definer stable as $$
declare w jsonb; c erp_companies; td text := erp_site_today(); cv jsonb;
begin
  w := erp_site_ok(_company,_token);
  if w is null then return json_build_object('published',false); end if;
  select * into c from erp_companies where id=_company;
  cv := coalesce(erp_site_doc(_company,'kv','webcache')->'v','{}'::jsonb);
  return json_build_object('published',true,'company',json_build_object('name',c.name,'logo',c.logo,'link',c.link),
    'site',(w - 'coupons') || jsonb_build_object(
       'banners',(select coalesce(jsonb_agg(b),'[]'::jsonb) from jsonb_array_elements(coalesce(w->'banners','[]'::jsonb)) b where coalesce(b->>'active','true')<>'false' and coalesce(b->>'from','')<=td and (coalesce(b->>'to','')='' or b->>'to'>=td)),
       'offers',(select coalesce(jsonb_agg(o - 'ids'),'[]'::jsonb) from jsonb_array_elements(coalesce(w->'offers','[]'::jsonb)) o where coalesce(o->>'active','true')<>'false' and coalesce(o->>'from','')<=td and (coalesce(o->>'to','')='' or o->>'to'>=td)),
       'hasCoupons',exists(select 1 from jsonb_array_elements(coalesce(w->'coupons','[]'::jsonb)) x where coalesce(x->>'active','true')<>'false')),
    'tax',(select data->'v' from erp_docs where company_id=_company and collection='kv' and id='tax'),
    'cur',(select data->'v' from erp_docs where company_id=_company and collection='kv' and id='currency'),
    'cats',(select coalesce(json_agg(json_build_object('c',cat,'n',n)),'[]'::json) from (select d->>'category' cat,count(*) n from erp_site_items(_company,w) where coalesce(d->>'category','')<>'' group by 1) x),
    'brands',(select coalesce(json_agg(json_build_object('b',br,'n',n) order by n desc),'[]'::json) from (select d->>'brand' br,count(*) n from erp_site_items(_company,w) where coalesce(d->>'brand','')<>'' group by 1) x),
    'scnt',(select coalesce(jsonb_object_agg(k,jsonb_array_length(v)),'{}'::jsonb) from jsonb_each(case when jsonb_typeof(cv->'scat')='object' then cv->'scat' else '{}'::jsonb end) e(k,v) where jsonb_typeof(v)='array'),
    'popular',(select coalesce(json_agg(k order by s desc),'[]'::json) from (select k,s from jsonb_each_text(erp_site_sum(_company,'search',7)) e(k,s) order by s::numeric desc limit 8) x),
    'news',(select json_build_object('id',id,'title',data->>'title','text',data->>'text','link',data->>'link','img',data->>'img','at',data->'at') from erp_docs
       where company_id=_company and collection='webcamp' and coalesce(data->>'site','')='true' and data->>'aud'='all' and coalesce((data->>'at')::numeric,0) > extract(epoch from now()-interval '14 days')*1000
       order by (data->>'at')::numeric desc limit 1),
    'branches',case when coalesce(w->>'showBranches','')='true' then (select coalesce(json_agg(json_build_object('name',data->>'name','address',data->>'address','phone',data->>'phone','city',data->>'city')),'[]'::json) from erp_docs where company_id=_company and collection='branch') else '[]'::json end);
end $$;

create or replace function erp_site_list(_company uuid,_p jsonb,_token text default null) returns json language plpgsql security definer stable as $$
declare w jsonb; q text := nullif(erp_site_nz(_p->>'q'),''); rawq text := nullif(trim(coalesce(_p->>'q','')),''); lim int := least(coalesce(nullif(_p->>'lim','')::int,24),60); total int; rows json; ids text[];
  cv jsonb; hb jsonb := '{}'::jsonb; hc jsonb := '{}'::jsonb; pr boolean; nowe numeric := extract(epoch from now()); srt text := coalesce(_p->>'sort','');
begin
  w := erp_site_ok(_company,_token);
  if w is null or coalesce(w->>'showProducts','true')='false' then return json_build_object('total',0,'items','[]'::json); end if;
  cv := coalesce(erp_site_doc(_company,'kv','webcache')->'v','{}'::jsonb);
  pr := coalesce(w->'proof'->>'on','')='true';
  if pr or srt='pop' then hb := erp_site_sum(_company,'bought',7); end if;
  if pr then hc := erp_site_sum(_company,'cart',2); end if;
  if _p ? 'ids' then ids := array(select jsonb_array_elements_text(_p->'ids')); end if;
  if nullif(_p->>'offer','') is not null then
    ids := array(select jsonb_array_elements_text(coalesce((select o->'ids' from jsonb_array_elements(coalesce(w->'offers','[]'::jsonb)) o where o->>'id'=_p->>'offer' limit 1),'[]'::jsonb)));
  end if;
  if nullif(_p->>'scat','') is not null then
    ids := array(select jsonb_array_elements_text(case when jsonb_typeof(cv->'scat'->(_p->>'scat'))='array' then cv->'scat'->(_p->>'scat') else '[]'::jsonb end));
  end if;
  with f as (select * from erp_site_items(_company,w) i where (ids is null or i.id=any(ids))
      and (q is null or erp_site_nz(i.d->>'name') like '%'||q||'%' or i.d->>'sku'=rawq or erp_site_nz(i.d->>'brand') like '%'||q||'%' or erp_site_nz(i.d->>'category') like '%'||q||'%' or erp_site_nz(i.d->>'nameEn') like '%'||q||'%')
      and (coalesce(_p->>'cat','')='' or i.d->>'category'=_p->>'cat') and (coalesce(_p->>'brand','')='' or i.d->>'brand'=_p->>'brand')
      and (coalesce(w->>'hideOut','')<>'true' or i.qty>0)
      and (coalesce(_p->>'avail','')<>'true' or i.qty>0)
      and i.price>=coalesce(nullif(_p->>'pmin','')::numeric,i.price)
      and i.price<=coalesce(nullif(_p->>'pmax','')::numeric,i.price)
      and (coalesce(_p->>'deals','')<>'true' or i.oldp is not null))
  select count(*)::int,(select coalesce(json_agg(json_build_object('id',t.id,'name',t.d->>'name','nameEn',t.d->>'nameEn','price',t.price,'old',t.oldp,'offer',t.offer,'cat',t.d->>'category','brand',t.d->>'brand','unit',t.d->>'unit','sku',t.d->>'sku',
        'img',coalesce(t.d->>'hasImg','')='true' or (t.d ? 'img'),'tx',coalesce(t.d->>'taxable','true')<>'false','q',case when coalesce(w->>'showQty','')='true' then least(t.qty,9999) else null end,
        'av',t.qty>0,'low',t.qty>0 and t.qty<=coalesce(nullif(w->>'lowQty','')::numeric,3),'desc',t.d->>'webDesc',
        'hb',case when pr then (hb->>t.id)::numeric end,'hc',case when pr then (hc->>t.id)::numeric end,
        'hv',case when pr then (select count(*) from erp_docs l, jsonb_array_elements_text(coalesce(l.data->'t','[]'::jsonb)) x where l.company_id=_company and l.collection='weblive' and l.id=t.id and x::numeric>nowe-900) end)),'[]'::json)
      from (select * from f
        order by case when srt='pa' then f.price end asc, case when srt='pd' then f.price end desc, case when srt='new' then f.d->>'_c' end desc,
          case when srt='pop' then coalesce((hb->>f.id)::numeric,0) end desc, case when srt='disc' then coalesce(f.oldp-f.price,0) end desc, (f.qty>0) desc, f.d->>'name'
        offset coalesce(nullif(_p->>'off','')::int,0) limit lim) t)
    into total, rows from f;
  return json_build_object('total',total,'items',rows);
end $$;

create or replace function erp_site_sess(_company uuid,_c text) returns json language plpgsql security definer as $$
declare tok text := encode(gen_random_bytes(24),'hex'); u jsonb;
begin
  perform erp_site_put(_company,'websess',tok,jsonb_build_object('c',_c,'exp',extract(epoch from now()+interval '90 days')));
  u := erp_site_doc(_company,'webcust',_c);
  return json_build_object('token',tok,'name',u->>'name','mobile',_c,'email',u->>'email','city',u->>'city','fav',coalesce(u->'fav','[]'::jsonb),
    'orders',(select count(*) from erp_docs where company_id=_company and collection='weborder' and data->>'cust'=_c and coalesce(data->>'status','')<>'cancelled'));
end $$;
drop function if exists erp_site_reg(uuid,text,text,text,text);
create or replace function erp_site_reg(_company uuid,_name text,_mobile text,_email text,_pass text,_sub boolean default true,_city text default '') returns json language plpgsql security definer as $$
declare m text := erp_site_norm(_mobile);
begin
  if erp_site_ok(_company,null) is null then raise exception 'SITE_CLOSED'; end if;
  if m !~ '^05[0-9]{8}$' then raise exception 'BAD_MOBILE'; end if;
  if length(coalesce(_pass,''))<6 or coalesce(trim(_name),'')='' then raise exception 'MISSING'; end if;
  if erp_site_doc(_company,'webcust',m) is not null then raise exception 'EXISTS'; end if;
  perform erp_site_put(_company,'webcust',m,jsonb_build_object('name',left(trim(_name),80),'mobile',m,'email',left(trim(coalesce(_email,'')),120),'ph',crypt(_pass,gen_salt('bf')),'at',extract(epoch from now())*1000,'orders',0,
    'sub',coalesce(_sub,true),'city',left(trim(coalesce(_city,'')),60)));
  perform erp_site_put(_company,'webstat',erp_site_today(),erp_jinc(erp_site_doc(_company,'webstat',erp_site_today()),'regs',null,1));
  return erp_site_sess(_company,m);
end $$;
create or replace function erp_site_me(_company uuid,_tok text) returns json language plpgsql security definer stable as $$
declare m text := erp_site_auth(_company,_tok); u jsonb := erp_site_doc(_company,'webcust',m);
begin
  return json_build_object('name',u->>'name','mobile',m,'email',u->>'email','city',u->>'city','sub',coalesce(u->>'sub','true')<>'false','address',u->'address','fav',coalesce(u->'fav','[]'::jsonb),
    'orders',(select coalesce(json_agg(json_build_object('no',data->>'no','at',data->'at','total',data->'total','status',data->>'status','track',data->>'track','carrier',data->>'carrier',
        'items',(select coalesce(jsonb_agg(jsonb_build_object('name',x->>'name','qty',x->'qty','price',x->'price')),'[]'::jsonb) from jsonb_array_elements(coalesce(data->'items','[]'::jsonb)) x),
        'log',data->'log','eta',data->>'eta','paid',coalesce(data->>'paid','')='true','pay',data->>'pay','disc',data->'disc','shipFee',data->'shipFee') order by data->>'at' desc),'[]'::json)
       from erp_docs where company_id=_company and collection='weborder' and data->>'cust'=m));
end $$;
drop function if exists erp_site_favset(uuid,text,jsonb);
create or replace function erp_site_favset(_company uuid,_tok text,_fav jsonb) returns json language plpgsql security definer as $$
declare m text := erp_site_auth(_company,_tok); u jsonb := erp_site_doc(_company,'webcust',m); a jsonb;
begin
  select coalesce(jsonb_agg(x),'[]'::jsonb) into a from (select distinct left(x,80) x from jsonb_array_elements_text(case when jsonb_typeof(_fav)='array' then _fav when jsonb_typeof(_fav->'v')='array' then _fav->'v' else '[]'::jsonb end) x limit 200) z;
  perform erp_site_put(_company,'webcust',m,u || jsonb_build_object('fav',a));
  return json_build_object('ok',true,'fav',a);
end $$;
create or replace function erp_site_profile(_company uuid,_tok text,_p jsonb) returns json language plpgsql security definer as $$
declare m text := erp_site_auth(_company,_tok); u jsonb := erp_site_doc(_company,'webcust',m);
begin
  u := u || jsonb_build_object('sub',coalesce(_p->>'sub','true')<>'false');
  if coalesce(trim(_p->>'name'),'')<>'' then u := u || jsonb_build_object('name',left(trim(_p->>'name'),80)); end if;
  if _p ? 'email' then u := u || jsonb_build_object('email',left(trim(coalesce(_p->>'email','')),120)); end if;
  if _p ? 'city' then u := u || jsonb_build_object('city',left(trim(coalesce(_p->>'city','')),60)); end if;
  perform erp_site_put(_company,'webcust',m,u);
  return json_build_object('ok',true);
end $$;
create or replace function erp_site_cancel(_company uuid,_tok text,_no text) returns json language plpgsql security definer as $$
declare m text := erp_site_auth(_company,_tok); o jsonb := erp_site_doc(_company,'weborder',_no);
begin
  if o is null or o->>'cust'<>m then raise exception 'NOT_FOUND'; end if;
  if coalesce(o->>'status','') not in ('new','pending_pay') then raise exception 'CANT_CANCEL'; end if;
  perform erp_site_put(_company,'weborder',_no,o || jsonb_build_object('status','cancelled','cancelBy','customer',
    'log',coalesce(o->'log','[]'::jsonb) || jsonb_build_array(jsonb_build_object('s','cancelled','at',extract(epoch from now())*1000,'by','customer'))));
  return json_build_object('ok',true);
end $$;
create or replace function erp_site_sub(_company uuid,_name text,_mobile text,_email text) returns json language plpgsql security definer as $$
declare m text := erp_site_norm(_mobile); e text := lower(trim(coalesce(_email,''))); k text;
begin
  if erp_site_ok(_company,null) is null then raise exception 'SITE_CLOSED'; end if;
  if m ~ '^05[0-9]{8}$' then k := m; elsif e ~ '^[^@\s]+@[^@\s]+\.[^@\s]+$' then k := e; m := ''; else raise exception 'BAD_CONTACT'; end if;
  perform erp_site_put(_company,'websub',left(k,120),jsonb_build_object('name',left(trim(coalesce(_name,'')),80),'mobile',m,'email',left(e,120),'at',extract(epoch from now())*1000,'on',true));
  return json_build_object('ok',true);
end $$;
create or replace function erp_site_inbox(_company uuid,_tok text) returns json language plpgsql security definer stable as $$
declare m text := erp_site_auth(_company,_tok);
begin
  return (select coalesce(json_agg(json_build_object('id',id,'title',data->>'title','text',data->>'text','link',data->>'link','img',data->>'img','at',data->'at') order by (data->>'at')::numeric desc),'[]'::json)
    from (select id,data from erp_docs where company_id=_company and collection='webcamp' and coalesce(data->>'site','')='true'
      and (data->>'aud'='all' or coalesce(data->'to','[]'::jsonb) ? m) order by (data->>'at')::numeric desc limit 30) x);
end $$;

create or replace function erp_site_order(_company uuid,_tok text,_o jsonb) returns json language plpgsql security definer as $$
declare w jsonb; m text; u jsonb; it jsonb; r record; items jsonb := '[]'::jsonb; sub numeric := 0; vat numeric := 0; tax numeric; cp jsonb; disc numeric := 0; fd numeric := 0; fo jsonb;
  z jsonb; fee numeric := 0; no text; n int; tot numeric; pay text := coalesce(_o->>'pay','cod'); st jsonb; td text := erp_site_today(); g text := left(coalesce(_o->>'geo',''),60);
begin
  w := erp_site_ok(_company,null); if w is null then raise exception 'SITE_CLOSED'; end if;
  m := erp_site_auth(_company,_tok); u := erp_site_doc(_company,'webcust',m);
  tax := coalesce((select (data->>'v')::numeric from erp_docs where company_id=_company and collection='kv' and id='tax'),0);
  for it in select * from jsonb_array_elements(coalesce(_o->'items','[]'::jsonb)) loop
    select * into r from erp_site_items(_company,w) i where i.id=it->>'id';
    if r.id is null then raise exception 'ITEM_GONE:%',it->>'id'; end if;
    if coalesce((it->>'q')::numeric,0)<=0 then continue; end if;
    if coalesce(w->>'backorder','')<>'true' and r.qty < (it->>'q')::numeric then raise exception 'NO_STOCK:%',r.d->>'name'; end if;
    items := items || jsonb_build_object('productId',r.id,'name',r.d->>'name','sku',r.d->>'sku','qty',(it->>'q')::numeric,'price',r.price,'taxable',coalesce(r.d->>'taxable','true')<>'false','offer',r.offer);
    sub := sub + r.price*(it->>'q')::numeric;
  end loop;
  if jsonb_array_length(items)=0 then raise exception 'EMPTY'; end if;
  if sub < coalesce((w->'ship'->>'minOrder')::numeric,0) then raise exception 'MIN_ORDER:%',w->'ship'->>'minOrder'; end if;
  cp := erp_site_coupon_calc(_company,w,_o->>'coupon',sub,m); if cp is not null then disc := (cp->>'disc')::numeric; end if;
  fo := w->'first';
  if coalesce(fo->>'on','')='true' and sub >= coalesce((fo->>'min')::numeric,0) and (cp is null or coalesce(fo->>'combine','')='true')
     and not exists(select 1 from erp_docs where company_id=_company and collection='weborder' and data->>'cust'=m and coalesce(data->>'status','')<>'cancelled') then
    fd := case when fo->>'type'='v' then coalesce((fo->>'value')::numeric,0) else round(sub*coalesce((fo->>'value')::numeric,0)/100,2) end;
    if coalesce((fo->>'cap')::numeric,0)>0 then fd := least(fd,(fo->>'cap')::numeric); end if;
    fd := greatest(0,least(fd,sub-disc)); disc := disc+fd;
  end if;
  if coalesce(_o->>'method','delivery')='pickup' then fee := 0;
  else
    select x into z from jsonb_array_elements(coalesce(w->'ship'->'zones','[]'::jsonb)) x where x->>'name'=_o->>'zone' limit 1;
    if z is null and jsonb_array_length(coalesce(w->'ship'->'zones','[]'::jsonb))>0 then raise exception 'BAD_ZONE'; end if;
    fee := coalesce((z->>'fee')::numeric,0);
    if coalesce((w->'ship'->>'freeOver')::numeric,0)>0 and sub-disc >= (w->'ship'->>'freeOver')::numeric then fee := 0; end if;
    if cp is not null and (cp->>'freeShip'='true') then fee := 0; end if;
  end if;
  select coalesce(sum(case when (x->>'taxable'='true') then (x->>'price')::numeric*(x->>'qty')::numeric else 0 end),0) into vat from jsonb_array_elements(items) x;
  vat := round(((vat*(case when sub>0 then (sub-disc)/sub else 1 end)) + fee) * tax/100,2);
  tot := round(sub-disc+fee+vat,2);
  select count(*)+1 into n from erp_docs where company_id=_company and collection='weborder';
  no := 'W-'||lpad(n::text,5,'0');
  while erp_site_doc(_company,'weborder',no) is not null loop n := n+1; no := 'W-'||lpad(n::text,5,'0'); end loop;
  perform erp_site_put(_company,'weborder',no,jsonb_build_object('no',no,'cust',m,'name',u->>'name','mobile',m,'email',u->>'email','items',items,'sub',sub,'disc',disc,'coupon',cp->>'code','firstDisc',fd,
    'method',coalesce(_o->>'method','delivery'),'zone',_o->>'zone','address',_o->'address','shipFee',fee,'vat',vat,'total',tot,'pay',pay,'note',left(coalesce(_o->>'note',''),500),'branch',_o->>'branch','geo',g,
    'status',case when pay in ('cod','bank','pickup') then 'new' else 'pending_pay' end,'at',extract(epoch from now())*1000,'log',jsonb_build_array(jsonb_build_object('s','new','at',extract(epoch from now())*1000))));
  perform erp_site_put(_company,'webcust',m,u || jsonb_build_object('orders',coalesce((u->>'orders')::int,0)+1,'address',_o->'address','lastOrder',extract(epoch from now())*1000));
  update erp_docs set data=data||'{"converted":true}'::jsonb where company_id=_company and collection='webcart' and id=m;
  st := erp_site_doc(_company,'webstat',td); st := erp_jinc(st,'orders',null,1); st := erp_jinc(st,'revenue',null,tot);
  if g<>'' then st := erp_jinc(st,'go',g,1); st := erp_jinc(st,'gr',g,tot); end if;
  for it in select * from jsonb_array_elements(items) loop st := erp_jinc(st,'bought',it->>'productId',(it->>'qty')::numeric); end loop;
  perform erp_site_put(_company,'webstat',td,st);
  return json_build_object('no',no,'total',tot,'sub',sub,'disc',disc,'firstDisc',fd,'shipFee',fee,'vat',vat,'pay',pay);
end $$;
create or replace function erp_site_track(_company uuid,_e jsonb) returns json language plpgsql security definer as $$
declare st jsonb; td text := erp_site_today(); x text; n int := 0; g text := left(coalesce(_e->>'g',''),60);
begin
  if erp_site_ok(_company,null) is null then return json_build_object('ok',false); end if;
  st := erp_site_doc(_company,'webstat',td);
  if coalesce(_e->>'visit','')='true' then st := erp_jinc(st,'visits',null,1); if coalesce(_e->>'newVisitor','')='true' then st := erp_jinc(st,'uniq',null,1); end if;
    if g<>'' then st := erp_jinc(st,'gv',g,1); end if; end if;
  for x in select jsonb_array_elements_text(coalesce(_e->'impr','[]'::jsonb)) loop n:=n+1; exit when n>120; st := erp_jinc(st,'impr',x,1); end loop;
  n := 0;
  for x in select jsonb_array_elements_text(coalesce(_e->'view','[]'::jsonb)) loop n:=n+1; exit when n>20; st := erp_jinc(st,'views',x,1); perform erp_site_live(_company,left(x,80)); end loop;
  for x in select jsonb_array_elements_text(coalesce(_e->'cart','[]'::jsonb)) loop st := erp_jinc(st,'cart',x,1); if g<>'' then st := erp_jinc(st,'gc',g,1); end if; end loop;
  for x in select jsonb_array_elements_text(coalesce(_e->'fav','[]'::jsonb)) loop st := erp_jinc(st,'fav',left(x,80),1); end loop;
  for x in select jsonb_array_elements_text(coalesce(_e->'search','[]'::jsonb)) loop st := erp_jinc(st,'search',left(lower(x),40),1); if g<>'' then st := erp_jinc(st,'gs',g,1); end if; end loop;
  for x in select jsonb_array_elements_text(coalesce(_e->'banner','[]'::jsonb)) loop st := erp_jinc(st,'banner',left(x,40),1); end loop;
  if coalesce(_e->>'checkout','')='true' then st := erp_jinc(st,'checkouts',null,1); if g<>'' then st := erp_jinc(st,'gk',g,1); end if; end if;
  perform erp_site_put(_company,'webstat',td,st);
  return json_build_object('ok',true);
end $$;
revoke execute on function erp_site_sum(uuid,text,int) from public, anon, authenticated;
revoke execute on function erp_site_live(uuid,text) from public, anon, authenticated;
grant execute on function erp_site_get2(uuid,text) to anon, authenticated;
grant execute on function erp_site_list(uuid,jsonb,text) to anon, authenticated;
grant execute on function erp_site_reg(uuid,text,text,text,text,boolean,text) to anon, authenticated;
grant execute on function erp_site_me(uuid,text) to anon, authenticated;
grant execute on function erp_site_favset(uuid,text,jsonb) to anon, authenticated;
grant execute on function erp_site_profile(uuid,text,jsonb) to anon, authenticated;
grant execute on function erp_site_cancel(uuid,text,text) to anon, authenticated;
grant execute on function erp_site_sub(uuid,text,text,text) to anon, authenticated;
grant execute on function erp_site_inbox(uuid,text) to anon, authenticated;
grant execute on function erp_site_order(uuid,text,jsonb) to anon, authenticated;
grant execute on function erp_site_track(uuid,jsonb) to anon, authenticated;

-- ===== website v4: faceted filters (brands, categories, materials, sizes, price range) =====
create or replace function erp_site_get2(_company uuid,_token text default null) returns json language plpgsql security definer stable as $$
declare w jsonb; c erp_companies; td text := erp_site_today(); cv jsonb;
begin
  w := erp_site_ok(_company,_token);
  if w is null then return json_build_object('published',false); end if;
  select * into c from erp_companies where id=_company;
  cv := coalesce(erp_site_doc(_company,'kv','webcache')->'v','{}'::jsonb);
  return json_build_object('published',true,'company',json_build_object('name',c.name,'logo',c.logo,'link',c.link),
    'site',(w - 'coupons') || jsonb_build_object(
       'banners',(select coalesce(jsonb_agg(b),'[]'::jsonb) from jsonb_array_elements(coalesce(w->'banners','[]'::jsonb)) b where coalesce(b->>'active','true')<>'false' and coalesce(b->>'from','')<=td and (coalesce(b->>'to','')='' or b->>'to'>=td)),
       'offers',(select coalesce(jsonb_agg(o - 'ids'),'[]'::jsonb) from jsonb_array_elements(coalesce(w->'offers','[]'::jsonb)) o where coalesce(o->>'active','true')<>'false' and coalesce(o->>'from','')<=td and (coalesce(o->>'to','')='' or o->>'to'>=td)),
       'hasCoupons',exists(select 1 from jsonb_array_elements(coalesce(w->'coupons','[]'::jsonb)) x where coalesce(x->>'active','true')<>'false')),
    'tax',(select data->'v' from erp_docs where company_id=_company and collection='kv' and id='tax'),
    'cur',(select data->'v' from erp_docs where company_id=_company and collection='kv' and id='currency'),
    'cats',(select coalesce(json_agg(json_build_object('c',cat,'n',n)),'[]'::json) from (select d->>'category' cat,count(*) n from erp_site_items(_company,w) where coalesce(d->>'category','')<>'' group by 1) x),
    'brands',(select coalesce(json_agg(json_build_object('b',br,'n',n) order by n desc),'[]'::json) from (select d->>'brand' br,count(*) n from erp_site_items(_company,w) where coalesce(d->>'brand','')<>'' group by 1) x),
    'mats',(select coalesce(json_agg(json_build_object('m',mt,'n',n) order by n desc),'[]'::json) from (select d->>'material' mt,count(*) n from erp_site_items(_company,w) where coalesce(d->>'material','')<>'' group by 1) x),
    'sizes',(select coalesce(json_agg(json_build_object('s',sz,'n',n) order by sz),'[]'::json) from (select sz,count(*) n from (select coalesce(nullif(i.d->>'size',''),nullif(cv->'size'->>i.id,''),nullif(i.d->>'unit','')) sz from erp_site_items(_company,w) i) y where sz is not null group by 1) x),
    'prange',(select json_build_object('min',coalesce(min(price),0),'max',coalesce(max(price),0)) from erp_site_items(_company,w)),
    'scnt',(select coalesce(jsonb_object_agg(k,jsonb_array_length(v)),'{}'::jsonb) from jsonb_each(case when jsonb_typeof(cv->'scat')='object' then cv->'scat' else '{}'::jsonb end) e(k,v) where jsonb_typeof(v)='array'),
    'popular',(select coalesce(json_agg(k order by s desc),'[]'::json) from (select k,s from jsonb_each_text(erp_site_sum(_company,'search',7)) e(k,s) order by s::numeric desc limit 8) x),
    'news',(select json_build_object('id',id,'title',data->>'title','text',data->>'text','link',data->>'link','img',data->>'img','at',data->'at') from erp_docs
       where company_id=_company and collection='webcamp' and coalesce(data->>'site','')='true' and data->>'aud'='all' and coalesce((data->>'at')::numeric,0) > extract(epoch from now()-interval '14 days')*1000
       order by (data->>'at')::numeric desc limit 1),
    'branches',case when coalesce(w->>'showBranches','')='true' then (select coalesce(json_agg(json_build_object('name',data->>'name','address',data->>'address','phone',data->>'phone','city',data->>'city')),'[]'::json) from erp_docs where company_id=_company and collection='branch') else '[]'::json end);
end $$;
create or replace function erp_site_list(_company uuid,_p jsonb,_token text default null) returns json language plpgsql security definer stable as $$
declare w jsonb; q text := nullif(erp_site_nz(_p->>'q'),''); rawq text := nullif(trim(coalesce(_p->>'q','')),''); lim int := least(coalesce(nullif(_p->>'lim','')::int,24),60); total int; rows json; ids text[];
  cv jsonb; hb jsonb := '{}'::jsonb; hc jsonb := '{}'::jsonb; pr boolean; nowe numeric := extract(epoch from now()); srt text := coalesce(_p->>'sort','');
begin
  w := erp_site_ok(_company,_token);
  if w is null or coalesce(w->>'showProducts','true')='false' then return json_build_object('total',0,'items','[]'::json); end if;
  cv := coalesce(erp_site_doc(_company,'kv','webcache')->'v','{}'::jsonb);
  pr := coalesce(w->'proof'->>'on','')='true';
  if pr or srt='pop' then hb := erp_site_sum(_company,'bought',7); end if;
  if pr then hc := erp_site_sum(_company,'cart',2); end if;
  if _p ? 'ids' then ids := array(select jsonb_array_elements_text(_p->'ids')); end if;
  if nullif(_p->>'offer','') is not null then
    ids := array(select jsonb_array_elements_text(coalesce((select o->'ids' from jsonb_array_elements(coalesce(w->'offers','[]'::jsonb)) o where o->>'id'=_p->>'offer' limit 1),'[]'::jsonb)));
  end if;
  if nullif(_p->>'scat','') is not null then
    ids := array(select jsonb_array_elements_text(case when jsonb_typeof(cv->'scat'->(_p->>'scat'))='array' then cv->'scat'->(_p->>'scat') else '[]'::jsonb end));
  end if;
  with f as (select * from erp_site_items(_company,w) i where (ids is null or i.id=any(ids))
      and (q is null or erp_site_nz(i.d->>'name') like '%'||q||'%' or i.d->>'sku'=rawq or erp_site_nz(i.d->>'brand') like '%'||q||'%' or erp_site_nz(i.d->>'category') like '%'||q||'%' or erp_site_nz(i.d->>'nameEn') like '%'||q||'%')
      and (coalesce(_p->>'cat','')='' or i.d->>'category'=_p->>'cat') and (coalesce(_p->>'brand','')='' or i.d->>'brand'=_p->>'brand')
      and (coalesce(w->>'hideOut','')<>'true' or i.qty>0)
      and (coalesce(_p->>'avail','')<>'true' or i.qty>0)
      and i.price>=coalesce(nullif(_p->>'pmin','')::numeric,i.price)
      and i.price<=coalesce(nullif(_p->>'pmax','')::numeric,i.price)
      and (coalesce(_p->>'deals','')<>'true' or i.oldp is not null)
      and (coalesce(jsonb_typeof(_p->'brands'),'')<>'array' or jsonb_array_length(_p->'brands')=0 or (_p->'brands') ? coalesce(i.d->>'brand',''))
      and (coalesce(jsonb_typeof(_p->'cats'),'')<>'array' or jsonb_array_length(_p->'cats')=0 or (_p->'cats') ? coalesce(i.d->>'category',''))
      and (coalesce(jsonb_typeof(_p->'mats'),'')<>'array' or jsonb_array_length(_p->'mats')=0 or (_p->'mats') ? coalesce(i.d->>'material',''))
      and (coalesce(jsonb_typeof(_p->'sizes'),'')<>'array' or jsonb_array_length(_p->'sizes')=0 or (_p->'sizes') ? coalesce(nullif(i.d->>'size',''),nullif(cv->'size'->>i.id,''),nullif(i.d->>'unit',''),'')))
  select count(*)::int,(select coalesce(json_agg(json_build_object('id',t.id,'name',t.d->>'name','nameEn',t.d->>'nameEn','price',t.price,'old',t.oldp,'offer',t.offer,'cat',t.d->>'category','brand',t.d->>'brand','unit',t.d->>'unit','mat',t.d->>'material','size',coalesce(nullif(t.d->>'size',''),nullif(cv->'size'->>t.id,'')),'sku',t.d->>'sku',
        'img',coalesce(t.d->>'hasImg','')='true' or (t.d ? 'img'),'tx',coalesce(t.d->>'taxable','true')<>'false','q',case when coalesce(w->>'showQty','')='true' then least(t.qty,9999) else null end,
        'av',t.qty>0,'low',t.qty>0 and t.qty<=coalesce(nullif(w->>'lowQty','')::numeric,3),'desc',t.d->>'webDesc',
        'hb',case when pr then (hb->>t.id)::numeric end,'hc',case when pr then (hc->>t.id)::numeric end,
        'hv',case when pr then (select count(*) from erp_docs l, jsonb_array_elements_text(coalesce(l.data->'t','[]'::jsonb)) x where l.company_id=_company and l.collection='weblive' and l.id=t.id and x::numeric>nowe-900) end)),'[]'::json)
      from (select * from f
        order by case when srt='pa' then f.price end asc, case when srt='pd' then f.price end desc, case when srt='new' then f.d->>'_c' end desc,
          case when srt='pop' then coalesce((hb->>f.id)::numeric,0) end desc, case when srt='disc' then coalesce(f.oldp-f.price,0) end desc, (f.qty>0) desc, f.d->>'name'
        offset coalesce(nullif(_p->>'off','')::int,0) limit lim) t)
    into total, rows from f;
  return json_build_object('total',total,'items',rows);
end $$;

-- ===== audit log (activity history) =====
create or replace function erp_list_range(_token text,_collection text,_from text,_to text) returns json language plpgsql security definer stable as $$
declare me erp_users;
begin
  me := erp_auth(_token);
  return coalesce((select json_agg(json_build_object('id',id,'data',data) order by id)
    from erp_docs where company_id=me.company_id and collection=_collection and id>=coalesce(_from,'') and id<coalesce(nullif(_to,''),'~')),'[]'::json);
end $$;
create or replace function erp_del_range(_token text,_collection text,_to text) returns int language plpgsql security definer as $$
declare me erp_users; n int;
begin
  me := erp_auth(_token);
  if me.role not in ('owner','manager') then raise exception 'FORBIDDEN'; end if;
  if _collection<>'auditlog' or coalesce(_to,'')='' then raise exception 'FORBIDDEN'; end if;
  delete from erp_docs where company_id=me.company_id and collection=_collection and id<_to;
  get diagnostics n = row_count;
  return n;
end $$;
grant execute on function erp_list_range(text,text,text,text) to anon, authenticated;
grant execute on function erp_del_range(text,text,text) to anon, authenticated;

-- ===== BK: trial period reset (owner only) + collection counts. Safe to re-run =====
create or replace function erp_company_stats(_token text) returns json language plpgsql security definer stable as $$
declare me erp_users;
begin
  me := erp_auth(_token);
  if me.role not in ('owner','manager') then raise exception 'FORBIDDEN'; end if;
  return (select coalesce(json_object_agg(collection,n),'{}'::json) from (select collection, count(*) n from erp_docs where company_id=me.company_id group by collection) x);
end $$;

create or replace function erp_company_reset(_token text,_keep_cols text[],_keep_kv text[],_keep_users boolean) returns json language plpgsql security definer as $$
declare me erp_users; n int := 0; k int := 0; u int := 0;
begin
  me := erp_auth(_token);
  if me.role <> 'owner' then raise exception 'FORBIDDEN'; end if;
  delete from erp_docs d where d.company_id=me.company_id and d.collection<>'kv'
    and not (d.collection = any(coalesce(_keep_cols,'{}'::text[])));
  get diagnostics n = row_count;
  delete from erp_docs d where d.company_id=me.company_id and d.collection='kv'
    and d.id not like '\_\_%'
    and not exists (select 1 from unnest(coalesce(_keep_kv,'{}'::text[])) p where d.id like p);
  get diagnostics k = row_count;
  if not coalesce(_keep_users,true) then
    delete from erp_sessions s using erp_users x where s.user_id=x.id and x.company_id=me.company_id and x.role<>'owner';
    delete from erp_users where company_id=me.company_id and role<>'owner';
    get diagnostics u = row_count;
  end if;
  return json_build_object('ok',true,'docs',n,'kv',k,'users',u);
end $$;
grant execute on function erp_company_stats(text) to anon, authenticated;
grant execute on function erp_company_reset(text,text[],text[],boolean) to anon, authenticated;

-- ===== BK: supplier / customer portal (registration, requests, appointments, messages). Safe to re-run =====
create or replace function erp_portal_party(_company uuid,_t text) returns jsonb language sql security definer stable as $$
  select jsonb_build_object('id',id,'d',data) from erp_docs
   where company_id=_company and collection='party' and length(coalesce(_t,''))>=16 and data->>'portalToken'=_t limit 1 $$;

create or replace function erp_portal_cfg(_company uuid) returns jsonb language sql security definer stable as $$
  select coalesce((select data->'v' from erp_docs where company_id=_company and collection='kv' and id='vportal'),'{}'::jsonb) $$;

create or replace function erp_portal(_company uuid,_op text,_t text default null,_d jsonb default '{}'::jsonb) returns json language plpgsql security definer as $$
declare cfg jsonb; p jsonb; pid text; nid text; cnt int; x jsonb; ms bigint; dd text; tt text; cap int;
begin
  if _company is null then raise exception 'NOT_FOUND'; end if;
  cfg := erp_portal_cfg(_company);
  p := erp_portal_party(_company,_t);
  pid := p->>'id';
  ms := (extract(epoch from now())*1000)::bigint;
  _d := coalesce(_d,'{}'::jsonb);
  if _op='cfg' then
    return json_build_object('cfg',cfg,'co',(select json_build_object('name',name,'logo',logo) from erp_companies where id=_company),
      'party',case when p is null then null else jsonb_build_object('id',pid,'name',p->'d'->>'name','type',p->'d'->>'type','mobile',p->'d'->>'mobile','email',p->'d'->>'email','vat',p->'d'->>'vat','cr',p->'d'->>'cr','address',p->'d'->>'address','city',p->'d'->>'city') end);
  elsif _op='apply' then
    if coalesce(cfg->>'applyOn','false')<>'true' then raise exception 'PORTAL_OFF'; end if;
    if length(_d::text)>8000000 then raise exception 'TOO_BIG'; end if;
    if coalesce(_d->>'name','')='' or coalesce(_d->>'mobile','')='' then raise exception 'MISSING'; end if;
    select count(*) into cnt from erp_docs where company_id=_company and collection='vapply' and data->>'mobile'=_d->>'mobile' and updated_at>now()-interval '1 day';
    if cnt>=5 then raise exception 'RATE_LIMIT'; end if;
    nid := upper(encode(gen_random_bytes(4),'hex'));
    insert into erp_docs(company_id,collection,id,data,updated_at) values(_company,'vapply',nid,
      (_d - 'status' - 'reply' - 'partyId' - 'portalToken' - 'code') || jsonb_build_object('status','new','at',ms,'code',nid),now());
    return json_build_object('ok',true,'code',nid);
  elsif _op='apply_status' then
    select data into x from erp_docs where company_id=_company and collection='vapply' and id=upper(coalesce(_d->>'code','')) and data->>'mobile'=coalesce(_d->>'mobile','');
    if x is null then raise exception 'NOT_FOUND'; end if;
    return json_build_object('status',x->>'status','reply',x->>'reply','name',x->>'name','at',x->'at','replyAt',x->'replyAt','portal',case when x->>'status'='approved' then x->>'portalToken' else null end);
  elsif _op='busy' then
    return (select coalesce(json_agg(json_build_object('date',data->>'date','time',data->>'time','dur',data->'dur')),'[]'::json) from erp_docs
      where company_id=_company and collection='vappt' and coalesce(data->>'status','') in ('pending','approved') and coalesce(data->>'date','')>=to_char(now() at time zone 'Asia/Riyadh','YYYY-MM-DD'));
  end if;
  -- everything below needs a valid party token
  if p is null then raise exception 'PORTAL_AUTH'; end if;
  if _op='my' then
    return json_build_object(
      'appts',(select coalesce(json_agg(data||jsonb_build_object('_id',id) order by data->>'date' desc,data->>'time' desc),'[]'::json) from erp_docs where company_id=_company and collection='vappt' and data->>'partyId'=pid),
      'reqs',(select coalesce(json_agg(data||jsonb_build_object('_id',id) order by updated_at desc),'[]'::json) from erp_docs where company_id=_company and collection='vreq' and data->>'partyId'=pid and coalesce(data->>'sent','false')='true'),
      'msgs',(select coalesce(json_agg(m order by (m->>'at')::bigint),'[]'::json) from (select data||jsonb_build_object('_id',id) m from erp_docs where company_id=_company and collection='pmsg' and data->>'partyId'=pid order by updated_at desc limit 300) z));
  elsif _op='msg' then
    if length(_d::text)>3000000 then raise exception 'TOO_BIG'; end if;
    if coalesce(_d->>'text','')='' and _d->'att' is null then raise exception 'MISSING'; end if;
    nid := encode(gen_random_bytes(8),'hex');
    insert into erp_docs(company_id,collection,id,data,updated_at) values(_company,'pmsg',nid,
      jsonb_build_object('partyId',pid,'partyName',p->'d'->>'name','ptype',p->'d'->>'type','from','party','text',left(coalesce(_d->>'text',''),4000),'att',_d->'att','at',ms,'read',false),now());
    return json_build_object('ok',true,'id',nid);
  elsif _op='seen' then
    update erp_docs set data=data||jsonb_build_object('pread',true) where company_id=_company and collection='pmsg' and data->>'partyId'=pid and data->>'from'='staff';
    return json_build_object('ok',true);
  elsif _op='req_reply' then
    select data into x from erp_docs where company_id=_company and collection='vreq' and id=_d->>'id' and data->>'partyId'=pid;
    if x is null then raise exception 'NOT_FOUND'; end if;
    if coalesce(x->>'status','') in ('closed','cancelled') then raise exception 'CLOSED'; end if;
    update erp_docs set data=data||jsonb_build_object('status',case when _d->>'decision' in ('accepted','rejected','partial','replied') then _d->>'decision' else 'replied' end,
      'response',left(coalesce(_d->>'response',''),4000),'lineDec',coalesce(_d->'lines','[]'::jsonb),'pickupDate',_d->>'pickupDate','respAt',ms,'respAtt',_d->'att'),updated_at=now()
      where company_id=_company and collection='vreq' and id=_d->>'id';
    return json_build_object('ok',true);
  elsif _op='book' then
    if coalesce(cfg#>>'{appt,on}','false')<>'true' then raise exception 'APPT_OFF'; end if;
    dd := coalesce(_d->>'date',''); tt := coalesce(_d->>'time','');
    if dd<to_char(now() at time zone 'Asia/Riyadh','YYYY-MM-DD') or tt='' then raise exception 'BAD_SLOT'; end if;
    cap := greatest(1,coalesce((cfg#>>'{appt,cap}')::int,1));
    select count(*) into cnt from erp_docs where company_id=_company and collection='vappt' and data->>'date'=dd and data->>'time'=tt and coalesce(data->>'status','') in ('pending','approved');
    if cnt>=cap then raise exception 'SLOT_BUSY'; end if;
    select count(*) into cnt from erp_docs where company_id=_company and collection='vappt' and data->>'partyId'=pid and coalesce(data->>'status','')='pending';
    if cnt>=5 then raise exception 'RATE_LIMIT'; end if;
    nid := encode(gen_random_bytes(8),'hex');
    insert into erp_docs(company_id,collection,id,data,updated_at) values(_company,'vappt',nid,
      jsonb_build_object('partyId',pid,'partyName',p->'d'->>'name','ptype',p->'d'->>'type','date',dd,'time',tt,'dur',coalesce((cfg#>>'{appt,slot}')::int,30),'purpose',left(coalesce(_d->>'purpose',''),500),'note',left(coalesce(_d->>'note',''),1000),'officer',coalesce(_d->>'officer',''),'status','pending','by','party','at',ms),now());
    return json_build_object('ok',true,'id',nid);
  elsif _op='appt_cancel' then
    update erp_docs set data=data||jsonb_build_object('status','cancelled','cancelBy','party','cancelAt',ms),updated_at=now()
      where company_id=_company and collection='vappt' and id=_d->>'id' and data->>'partyId'=pid and coalesce(data->>'status','') in ('pending','approved');
    return json_build_object('ok',true);
  elsif _op='profile' then
    update erp_docs set data=data||jsonb_build_object('portalUpd',jsonb_build_object('at',ms,'d',_d)),updated_at=now() where company_id=_company and collection='party' and id=pid;
    return json_build_object('ok',true);
  end if;
  raise exception 'BAD_OP';
end $$;
grant execute on function erp_portal(uuid,text,text,jsonb) to anon, authenticated;
revoke execute on function erp_portal_party(uuid,text) from public, anon, authenticated;
revoke execute on function erp_portal_cfg(uuid) from public, anon, authenticated;

-- ===== CD: website customer chat (site assistant + staff handover). Safe to re-run =====
create or replace function erp_site_chat(_company uuid,_sid text,_p jsonb) returns json language plpgsql security definer as $$
declare d jsonb; msgs jsonb; x jsonb; n int := 0; nc int := 0; m text := null; now_ms numeric := extract(epoch from now())*1000; since numeric := coalesce((_p->>'since')::numeric,0);
begin
  if erp_site_ok(_company,null) is null then raise exception 'SITE_CLOSED'; end if;
  if coalesce(_sid,'') !~ '^[A-Za-z0-9_-]{12,64}$' then raise exception 'BAD_SID'; end if;
  if coalesce(_p->>'tok','')<>'' then begin m := erp_site_auth(_company,_p->>'tok'); exception when others then m := null; end; end if;
  d := erp_site_doc(_company,'webchat',_sid);
  if d is null then
    if jsonb_array_length(coalesce(_p->'add','[]'::jsonb))=0 then return json_build_object('mode','bot','msgs','[]'::json); end if;
    d := jsonb_build_object('sid',_sid,'at',now_ms,'msgs','[]'::jsonb,'mode','bot','unread',0);
  end if;
  msgs := coalesce(d->'msgs','[]'::jsonb);
  for x in select * from jsonb_array_elements(coalesce(_p->'add','[]'::jsonb)) loop
    n := n+1; exit when n>3;
    if coalesce(x->>'f','') not in ('c','b') or coalesce(x->>'t','')='' then continue; end if;
    if x->>'f'='c' then nc := nc+1; end if;
    msgs := msgs || jsonb_build_array(jsonb_build_object('f',x->>'f','t',left(x->>'t',1500),'at',now_ms));
  end loop;
  if n>0 then
    if jsonb_array_length(msgs)>200 then msgs := (select jsonb_agg(e order by i) from (select e,i from jsonb_array_elements(msgs) with ordinality t(e,i) order by i desc limit 200) z); end if;
    d := d || jsonb_build_object('msgs',msgs,'last',now_ms,'unread',coalesce((d->>'unread')::int,0)+nc);
    if coalesce(_p->>'need','')='true' then d := d || jsonb_build_object('need',true,'mode',case when d->>'mode'='closed' then 'bot' else coalesce(d->>'mode','bot') end); end if;
    if d->>'mode'='closed' and nc>0 then d := d || jsonb_build_object('mode','bot'); end if;
    if m is not null then d := d || jsonb_build_object('cust',m,'contact',m); end if;
    if coalesce(_p->>'name','')<>'' then d := d || jsonb_build_object('name',left(_p->>'name',60)); end if;
    if coalesce(_p->>'contact','')<>'' and m is null then d := d || jsonb_build_object('contact',left(_p->>'contact',40)); end if;
    perform erp_site_put(_company,'webchat',_sid,d);
  end if;
  return json_build_object('mode',coalesce(d->>'mode','bot'),'staff',d->>'staff',
    'msgs',(select coalesce(jsonb_agg(e),'[]'::jsonb) from jsonb_array_elements(msgs) e where e->>'f'='s' and coalesce((e->>'at')::numeric,0)>since));
end $$;
grant execute on function erp_site_chat(uuid,text,jsonb) to anon, authenticated;

-- CJ: delete a company's data copy in small batches (avoids "canceling statement due to statement timeout"). Safe to re-run
create or replace function erp_srv_purge(_secret text,_company uuid,_limit int default 1000)
returns json language plpgsql security definer as $$
declare n int; sc text;
begin
  perform erp_srv_ok(_secret);
  select server_code into sc from erp_companies where id=_company;
  if coalesce(sc,'')<>'' and sc=coalesce(erp_my_code(),'S1') then raise exception 'ACTIVE_COPY'; end if;
  delete from erp_docs where ctid = any(array(select ctid from erp_docs where company_id=_company limit greatest(1,least(coalesce(_limit,1000),5000))));
  get diagnostics n = row_count;
  if n=0 then delete from erp_sessions where company_id=_company; end if;
  return json_build_object('deleted',n,'done',not exists(select 1 from erp_docs where company_id=_company));
end $$;
revoke execute on function erp_srv_purge(text,uuid,int) from public;
grant execute on function erp_srv_purge(text,uuid,int) to anon, authenticated;
select 'cj_ok' as status;

-- CK: complete removal of a non-active company copy + 'compact' server command. Safe to re-run
create or replace function erp_srv_purge(_secret text,_company uuid,_limit int default 1000)
returns json language plpgsql security definer as $$
declare n int; sc text; mc text := coalesce(erp_my_code(),'S1'); removed boolean := false;
begin
  perform erp_srv_ok(_secret);
  select server_code into sc from erp_companies where id=_company;
  if coalesce(sc,'')<>'' and sc=mc then raise exception 'ACTIVE_COPY'; end if;
  delete from erp_docs where ctid = any(array(select ctid from erp_docs where company_id=_company limit greatest(1,least(coalesce(_limit,1000),5000))));
  get diagnostics n = row_count;
  if n=0 then
    -- last step: sessions, users and (on a local server) the company row itself
    delete from erp_sessions where company_id=_company;
    -- on the main server (S1) the company row and its users are the registry (super list, owner) - keep them
    if mc<>'S1' then delete from erp_users where company_id=_company and not coalesce(is_super,false); delete from erp_companies where id=_company; end if;
    removed := true;
  end if;
  return json_build_object('deleted',n,'done',removed,'left',(select count(*) from erp_docs where company_id=_company));
end $$;
revoke execute on function erp_srv_purge(text,uuid,int) from public;
grant execute on function erp_srv_purge(text,uuid,int) to anon, authenticated;

-- CP: login protection against password guessing (per account + per IP), works on the main and on every server. Safe to re-run
create table if not exists erp_login_fails(id bigserial primary key, username text, ip text, at timestamptz not null default now());
alter table erp_login_fails enable row level security;
create index if not exists erp_login_fails_u on erp_login_fails(username, at);
create index if not exists erp_login_fails_ip on erp_login_fails(ip, at);

create or replace function erp_req_ip() returns text language plpgsql stable as $$
declare h json;
begin
  begin h := nullif(current_setting('request.headers', true),'')::json; exception when others then h := null; end;
  return left(coalesce(nullif(h->>'cf-connecting-ip',''), nullif(trim(split_part(coalesce(h->>'x-forwarded-for',''),',',1)),''), nullif(h->>'x-real-ip',''), ''), 60);
end $$;

-- 5 wrong passwords for one account within 15 minutes, or 30 from one address -> locked for 15 minutes
create or replace function erp_login_guard(_u text) returns text language plpgsql security definer as $$
declare n int; first_at timestamptz; ip text := erp_req_ip(); m int;
begin
  delete from erp_login_fails where at < now() - interval '1 day';
  select count(*), min(at) into n, first_at from erp_login_fails where username=_u and at > now() - interval '15 minutes';
  if n >= 5 then m := greatest(1, ceil(extract(epoch from (first_at + interval '15 minutes' - now()))/60)::int); return 'LOCKED:'||m; end if;
  if ip<>'' then
    select count(*), min(at) into n, first_at from erp_login_fails where ip=erp_req_ip() and at > now() - interval '15 minutes';
    if n >= 30 then m := greatest(1, ceil(extract(epoch from (first_at + interval '15 minutes' - now()))/60)::int); return 'LOCKED:'||m; end if;
  end if;
  return null;
end $$;
create or replace function erp_login_failed(_u text) returns int language plpgsql security definer as $$
declare n int;
begin
  insert into erp_login_fails(username,ip) values(_u, erp_req_ip());
  select count(*) into n from erp_login_fails where username=_u and at > now() - interval '15 minutes';
  return greatest(0, 5 - n);
end $$;

create or replace function erp_login2(_username text,_password text,_company uuid)
returns json language plpgsql security definer as $$
declare u erp_users; c erp_companies; tok text; un text := lower(trim(coalesce(_username,''))); g text;
begin
  g := erp_login_guard(un); if g is not null then return json_build_object('error',g); end if;
  select * into u from erp_users where username=un and active=true;
  if u.id is null or u.is_super or u.company_id is distinct from _company or u.pass_hash<>crypt(coalesce(_password,''),u.pass_hash) then
    return json_build_object('error','BAD_CREDENTIALS:'||erp_login_failed(un)); end if;
  perform erp_company_here(u.company_id);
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
  delete from erp_login_fails where username=un;
  select * into c from erp_companies where id=u.company_id;
  tok:=encode(gen_random_bytes(24),'hex');
  insert into erp_sessions(token,user_id,company_id) values(tok,u.id,u.company_id);
  return json_build_object('token',tok,'user',json_build_object('id',u.id,'company_id',u.company_id,'name',u.name,'role',u.role,'username',u.username,'is_super',false),
    'company',json_build_object('id',c.id,'name',c.name,'logo',c.logo,'link',c.link,'code',c.code));
end $$;

create or replace function erp_super_login(_username text,_password text)
returns json language plpgsql security definer as $$
declare u erp_users; tok text; un text := 'super:'||lower(trim(coalesce(_username,''))); g text;
begin
  g := erp_login_guard(un); if g is not null then return json_build_object('error',g); end if;
  select * into u from erp_users where username=lower(trim(coalesce(_username,''))) and is_super and active=true;
  if u.id is null or u.pass_hash<>crypt(coalesce(_password,''),u.pass_hash) then return json_build_object('error','BAD_CREDENTIALS:'||erp_login_failed(un)); end if;
  delete from erp_login_fails where username=un;
  tok:=encode(gen_random_bytes(24),'hex');
  insert into erp_sessions(token,user_id,company_id) values(tok,u.id,null);
  return json_build_object('token',tok,'user',json_build_object('id',u.id,'username',u.username,'name',u.name,'role',u.role,'is_super',true),'company',null);
end $$;

revoke execute on function erp_login_guard(text) from public, anon, authenticated;
revoke execute on function erp_login_failed(text) from public, anon, authenticated;
revoke execute on function erp_req_ip() from public, anon, authenticated;
grant execute on function erp_login2(text,text,uuid) to anon, authenticated;
grant execute on function erp_login(text,text) to anon, authenticated;
grant execute on function erp_super_login(text,text) to anon, authenticated;
select 'cp_ok' as status;

-- ===== CP2: company sections split across servers (storage/communication/logs server). Safe to re-run =====
create table if not exists erp_parts(company_id uuid primary key, home_code text, cols jsonb not null default '[]'::jsonb, created_at timestamptz not null default now());
alter table erp_parts enable row level security;
create table if not exists erp_replicas (company_id uuid primary key, branch_id text, main_code text, created_at timestamptz not null default now());
alter table erp_replicas enable row level security;

create or replace function erp_company_here(_cid uuid) returns void language plpgsql security definer stable as $$
declare sc text; mc text;
begin
  if _cid is null then return; end if;
  if exists(select 1 from erp_replicas where company_id=_cid) then return; end if;
  if exists(select 1 from erp_parts where company_id=_cid) then return; end if;
  select server_code into sc from erp_companies where id=_cid;
  mc := erp_my_code();
  if sc = 'MOVING' then raise exception 'MOVED'; end if;
  if sc is not null and mc is not null and sc<>mc then raise exception 'MOVED'; end if;
end $$;

create or replace function erp_srv_part(_secret text,_company uuid,_op text,_rows jsonb default '{}'::jsonb,_offset int default 0,_limit int default 200)
returns json language plpgsql security definer as $$
declare n int := 0; cols text[];
begin
  perform erp_srv_ok(_secret);
  cols := array(select jsonb_array_elements_text(coalesce(_rows->'cols','[]'::jsonb)));
  if _op='set' then
    insert into erp_parts(company_id,home_code,cols) values(_company,_rows->>'home',coalesce(_rows->'cols','[]'::jsonb))
      on conflict(company_id) do update set home_code=excluded.home_code, cols=excluded.cols;
    return json_build_object('ok',true);
  elsif _op='get' then
    return (select row_to_json(p) from erp_parts p where company_id=_company);
  elsif _op='del' then
    delete from erp_parts where company_id=_company; return json_build_object('ok',true);
  elsif _op='count' then
    return json_build_object('docs',(select count(*) from erp_docs where company_id=_company and collection=any(cols)),
      'bytes',(select coalesce(sum(pg_column_size(data)),0) from erp_docs where company_id=_company and collection=any(cols)));
  elsif _op='export' then
    return coalesce((select json_agg(json_build_object('c',collection,'i',id,'d',data,'u',updated_at))
      from (select collection,id,data,updated_at from erp_docs where company_id=_company and collection=any(cols)
            order by collection,id offset coalesce(_offset,0) limit least(coalesce(_limit,200),500)) t),'[]'::json);
  elsif _op='purge' then
    -- removes only the listed sections' records of this company (after they were copied to the other server)
    delete from erp_docs where company_id=_company and collection=any(cols); get diagnostics n = row_count;
    return json_build_object('ok',true,'deleted',n);
  end if;
  raise exception 'BAD_OP';
end $$;
revoke execute on function erp_srv_part(text,uuid,text,jsonb,int,int) from public;
grant execute on function erp_srv_part(text,uuid,text,jsonb,int,int) to anon, authenticated;

-- product images for the public website, served by the storage server when images are split to it
create or replace function erp_site_imgs(_company uuid,_ids text[],_token text default null) returns json language plpgsql security definer stable as $$
begin
  if exists(select 1 from erp_parts where company_id=_company and cols ? 'pimg') then
    return coalesce((select json_agg(json_build_object('id',i.id,'img',i.data->>'img')) from erp_docs i
       where i.company_id=_company and i.collection='pimg' and i.id = any(_ids[1:60])),'[]'::json);
  end if;
  if erp_site_ok(_company,_token) is null then return '[]'::json; end if;
  return coalesce((select json_agg(json_build_object('id',p.id,'img',coalesce(i.data->>'img',p.data->>'img'))) from erp_docs p
     left join erp_docs i on i.company_id=p.company_id and i.collection='pimg' and i.id=p.id
     where p.company_id=_company and p.collection='product' and p.id = any(_ids[1:60]) and coalesce(p.data->>'web','')<>'hide'),'[]'::json);
end $$;
grant execute on function erp_site_imgs(uuid,text[],text) to anon, authenticated;
select 'cp2_common_ok' as status;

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

-- ===== CR: professional shipping rules for the online store (free first order, limited-time free shipping, per-zone, categories, express, COD fee). Safe to re-run =====
create or replace function erp_site_ship(_company uuid,w jsonb,m text,items jsonb,sub numeric,disc numeric,_o jsonb,cp jsonb)
returns jsonb language plpgsql security definer stable as $$
declare S jsonb := coalesce(w->'ship','{}'::jsonb); z jsonb; base numeric := 0; fee numeric := 0; exf numeric := 0; codf numeric := 0; why text := ''; qty numeric := 0;
  td text := erp_site_today(); P jsonb := S->'promo'; F jsonb := S->'freeFirst'; XP jsonb := S->'express'; net numeric := sub-disc; allfree boolean; first boolean;
begin
  if coalesce(_o->>'method','delivery')='pickup' then return jsonb_build_object('fee',0,'base',0,'express',0,'cod',0,'free',true,'why','pickup'); end if;
  select x into z from jsonb_array_elements(coalesce(S->'zones','[]'::jsonb)) x where x->>'name'=_o->>'zone' limit 1;
  if z is null and jsonb_array_length(coalesce(S->'zones','[]'::jsonb))>0 then raise exception 'BAD_ZONE'; end if;
  select coalesce(sum((x->>'qty')::numeric),0) into qty from jsonb_array_elements(items) x;
  base := coalesce((z->>'fee')::numeric,0) + greatest(0,qty-1)*coalesce((S->>'perItem')::numeric,0);
  if coalesce((S->>'maxFee')::numeric,0)>0 then base := least(base,(S->>'maxFee')::numeric); end if;
  fee := base;
  first := m is not null and not exists(select 1 from erp_docs where company_id=_company and collection='weborder' and data->>'cust'=m and coalesce(data->>'status','')<>'cancelled');
  select coalesce(bool_and(coalesce(x->>'freeShip','')='true'),false) into allfree from jsonb_array_elements(items) x;
  if cp is not null and cp->>'freeShip'='true' then fee := 0; why := 'coupon';
  elsif coalesce(F->>'on','')='true' and first and net >= coalesce((F->>'min')::numeric,0) then fee := 0; why := 'first';
  elsif coalesce(P->>'on','')='true' and td >= coalesce(nullif(P->>'from',''),'0000') and td <= coalesce(nullif(P->>'to',''),'9999')
        and net >= coalesce((P->>'min')::numeric,0)
        and (jsonb_array_length(coalesce(P->'zones','[]'::jsonb))=0 or (P->'zones') ? coalesce(_o->>'zone','')) then fee := 0; why := 'promo';
  elsif coalesce((z->>'freeOver')::numeric,0)>0 and net >= (z->>'freeOver')::numeric then fee := 0; why := 'zone';
  elsif coalesce((S->>'freeOver')::numeric,0)>0 and net >= (S->>'freeOver')::numeric then fee := 0; why := 'over';
  elsif allfree and jsonb_array_length(items)>0 then fee := 0; why := 'items';
  end if;
  if coalesce(_o->>'speed','')='express' and coalesce(XP->>'on','')='true' then
    exf := coalesce((z->>'express')::numeric, (XP->>'fee')::numeric, 0);
    if why<>'' and coalesce(XP->>'freeToo','')='true' then exf := 0; end if;
  end if;
  if coalesce(_o->>'pay','cod')='cod' then codf := coalesce((S->>'codFee')::numeric,0); end if;
  return jsonb_build_object('fee',fee+exf+codf,'base',base,'ship',fee,'express',exf,'cod',codf,'free',fee=0,'why',why,'first',first,
    'days',case when coalesce(_o->>'speed','')='express' and coalesce(XP->>'on','')='true' then coalesce(z->>'expressDays',XP->>'days') else z->>'days' end);
end $$;
revoke execute on function erp_site_ship(uuid,jsonb,text,jsonb,numeric,numeric,jsonb,jsonb) from public, anon, authenticated;

-- items + discounts priced on the server (shared by quote and order)
create or replace function erp_site_price(_company uuid,w jsonb,m text,_o jsonb) returns jsonb language plpgsql security definer stable as $$
declare it jsonb; r record; items jsonb := '[]'::jsonb; sub numeric := 0; cp jsonb; disc numeric := 0; fd numeric := 0; fo jsonb; cats jsonb := coalesce(w->'ship'->'freeCats','[]'::jsonb);
begin
  for it in select * from jsonb_array_elements(coalesce(_o->'items','[]'::jsonb)) loop
    select * into r from erp_site_items(_company,w) i where i.id=it->>'id';
    if r.id is null then raise exception 'ITEM_GONE:%',it->>'id'; end if;
    if coalesce((it->>'q')::numeric,0)<=0 then continue; end if;
    if coalesce(w->>'backorder','')<>'true' and r.qty < (it->>'q')::numeric then raise exception 'NO_STOCK:%',r.d->>'name'; end if;
    items := items || jsonb_build_object('productId',r.id,'name',r.d->>'name','sku',r.d->>'sku','qty',(it->>'q')::numeric,'price',r.price,'taxable',coalesce(r.d->>'taxable','true')<>'false','offer',r.offer,
      'freeShip',coalesce(r.d->>'freeShip','')='true' or (coalesce(r.d->>'category','')<>'' and cats ? (r.d->>'category')));
    sub := sub + r.price*(it->>'q')::numeric;
  end loop;
  if jsonb_array_length(items)=0 then raise exception 'EMPTY'; end if;
  cp := erp_site_coupon_calc(_company,w,_o->>'coupon',sub,m); if cp is not null then disc := (cp->>'disc')::numeric; end if;
  fo := w->'first';
  if m is not null and coalesce(fo->>'on','')='true' and sub >= coalesce((fo->>'min')::numeric,0) and (cp is null or coalesce(fo->>'combine','')='true')
     and not exists(select 1 from erp_docs where company_id=_company and collection='weborder' and data->>'cust'=m and coalesce(data->>'status','')<>'cancelled') then
    fd := case when fo->>'type'='v' then coalesce((fo->>'value')::numeric,0) else round(sub*coalesce((fo->>'value')::numeric,0)/100,2) end;
    if coalesce((fo->>'cap')::numeric,0)>0 then fd := least(fd,(fo->>'cap')::numeric); end if;
    fd := greatest(0,least(fd,sub-disc)); disc := disc+fd;
  end if;
  return jsonb_build_object('items',items,'sub',sub,'disc',disc,'fd',fd,'cp',cp);
end $$;
revoke execute on function erp_site_price(uuid,jsonb,text,jsonb) from public, anon, authenticated;

-- exact totals before confirming (the checkout shows them live)
create or replace function erp_site_quote(_company uuid,_tok text,_o jsonb) returns json language plpgsql security definer as $$
declare w jsonb; m text; pr jsonb; sh jsonb; tax numeric; vat numeric; sub numeric; disc numeric;
begin
  w := erp_site_ok(_company,null); if w is null then raise exception 'SITE_CLOSED'; end if;
  begin m := case when coalesce(_tok,'')='' then null else erp_site_auth(_company,_tok) end; exception when others then m := null; end;
  pr := erp_site_price(_company,w,m,_o); sub := (pr->>'sub')::numeric; disc := (pr->>'disc')::numeric;
  sh := erp_site_ship(_company,w,m,pr->'items',sub,disc,_o,pr->'cp');
  tax := coalesce((select (data->>'v')::numeric from erp_docs where company_id=_company and collection='kv' and id='tax'),0);
  select coalesce(sum(case when (x->>'taxable'='true') then (x->>'price')::numeric*(x->>'qty')::numeric else 0 end),0) into vat from jsonb_array_elements(pr->'items') x;
  vat := round(((vat*(case when sub>0 then (sub-disc)/sub else 1 end)) + (sh->>'fee')::numeric) * tax/100,2);
  return json_build_object('sub',sub,'disc',disc,'firstDisc',pr->'fd','ship',sh,'vat',vat,'total',round(sub-disc+(sh->>'fee')::numeric+vat,2),
    'minOrder',coalesce((w->'ship'->>'minOrder')::numeric,0));
end $$;
grant execute on function erp_site_quote(uuid,text,jsonb) to anon, authenticated;

create or replace function erp_site_order(_company uuid,_tok text,_o jsonb) returns json language plpgsql security definer as $$
declare w jsonb; m text; u jsonb; it jsonb; items jsonb; sub numeric; vat numeric := 0; tax numeric; cp jsonb; disc numeric; fd numeric; pr jsonb; sh jsonb;
  fee numeric := 0; no text; n int; tot numeric; pay text := coalesce(_o->>'pay','cod'); st jsonb; td text := erp_site_today(); g text := left(coalesce(_o->>'geo',''),60);
begin
  w := erp_site_ok(_company,null); if w is null then raise exception 'SITE_CLOSED'; end if;
  m := erp_site_auth(_company,_tok); u := erp_site_doc(_company,'webcust',m);
  tax := coalesce((select (data->>'v')::numeric from erp_docs where company_id=_company and collection='kv' and id='tax'),0);
  pr := erp_site_price(_company,w,m,_o); items := pr->'items'; sub := (pr->>'sub')::numeric; disc := (pr->>'disc')::numeric; fd := (pr->>'fd')::numeric; cp := pr->'cp';
  if cp='null'::jsonb then cp := null; end if;
  if sub < coalesce((w->'ship'->>'minOrder')::numeric,0) then raise exception 'MIN_ORDER:%',w->'ship'->>'minOrder'; end if;
  sh := erp_site_ship(_company,w,m,items,sub,disc,_o,cp); fee := (sh->>'fee')::numeric;
  select coalesce(sum(case when (x->>'taxable'='true') then (x->>'price')::numeric*(x->>'qty')::numeric else 0 end),0) into vat from jsonb_array_elements(items) x;
  vat := round(((vat*(case when sub>0 then (sub-disc)/sub else 1 end)) + fee) * tax/100,2);
  tot := round(sub-disc+fee+vat,2);
  select count(*)+1 into n from erp_docs where company_id=_company and collection='weborder';
  no := 'W-'||lpad(n::text,5,'0');
  while erp_site_doc(_company,'weborder',no) is not null loop n := n+1; no := 'W-'||lpad(n::text,5,'0'); end loop;
  perform erp_site_put(_company,'weborder',no,jsonb_build_object('no',no,'cust',m,'name',u->>'name','mobile',m,'email',u->>'email','items',items,'sub',sub,'disc',disc,'coupon',cp->>'code','firstDisc',fd,
    'method',coalesce(_o->>'method','delivery'),'zone',_o->>'zone','address',_o->'address','shipFee',fee,'ship',sh,'speed',coalesce(_o->>'speed','std'),'vat',vat,'total',tot,'pay',pay,'note',left(coalesce(_o->>'note',''),500),'branch',_o->>'branch','geo',g,
    'status',case when pay in ('cod','bank','pickup') then 'new' else 'pending_pay' end,'at',extract(epoch from now())*1000,'log',jsonb_build_array(jsonb_build_object('s','new','at',extract(epoch from now())*1000))));
  perform erp_site_put(_company,'webcust',m,u || jsonb_build_object('orders',coalesce((u->>'orders')::int,0)+1,'address',_o->'address','lastOrder',extract(epoch from now())*1000));
  update erp_docs set data=data||'{"converted":true}'::jsonb where company_id=_company and collection='webcart' and id=m;
  st := erp_site_doc(_company,'webstat',td); st := erp_jinc(st,'orders',null,1); st := erp_jinc(st,'revenue',null,tot);
  if g<>'' then st := erp_jinc(st,'go',g,1); st := erp_jinc(st,'gr',g,tot); end if;
  for it in select * from jsonb_array_elements(items) loop st := erp_jinc(st,'bought',it->>'productId',(it->>'qty')::numeric); end loop;
  perform erp_site_put(_company,'webstat',td,st);
  return json_build_object('no',no,'total',tot,'sub',sub,'disc',disc,'firstDisc',fd,'shipFee',fee,'ship',sh,'vat',vat,'pay',pay);
end $$;
grant execute on function erp_site_order(uuid,text,jsonb) to anon, authenticated;
select 'cr_common_ok' as status;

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

-- ===== CT: website speed — product price/stock lookups without re-copying the cache for every product =====
create or replace function erp_site_items(_company uuid,_w jsonb) returns table(id text,d jsonb,price numeric,oldp numeric,offer text,qty numeric) language sql security definer stable as $$
  with v as materialized (select coalesce(erp_site_doc(_company,'kv','webcache')->'v','{}'::jsonb) v),
  c as materialized (select coalesce(v.v->'price','{}'::jsonb) pr, coalesce(v.v->'old','{}'::jsonb) ol, coalesce(v.v->'offer','{}'::jsonb) ofr, coalesce(v.v->'qty','{}'::jsonb) qt from v),
  hc as materialized (select coalesce(_w->'hideCats','[]'::jsonb) h)
  select p.id,p.data,
    coalesce((c.pr->>p.id)::numeric,(p.data->>'price')::numeric,0),
    (c.ol->>p.id)::numeric, c.ofr->>p.id,
    case when coalesce(p.data->>'track','true')='false' or coalesce(p.data->>'kind','sale')='service' then 999999
      else coalesce((c.qt->>p.id)::numeric,(p.data->>'stock')::numeric,0) end
  from erp_docs p, c, hc where p.company_id=_company and p.collection='product'
    and coalesce(p.data->>'active','true')<>'false' and coalesce(p.data->>'raw','false')<>'true' and coalesce(p.data->>'kind','sale') in ('sale','service')
    and coalesce(p.data->>'web','')<>'hide' and not (hc.h ? coalesce(p.data->>'category','')) $$;
revoke execute on function erp_site_items(uuid,jsonb) from public, anon, authenticated;

-- CU: no web request may run longer than 60 seconds (protects the server from runaway queries)
do $$ begin
  if exists(select 1 from pg_roles where rolname='anon') then execute 'alter role anon set statement_timeout=''60s'''; end if;
  if exists(select 1 from pg_roles where rolname='authenticated') then execute 'alter role authenticated set statement_timeout=''60s'''; end if;
exception when others then null; end $$;

-- ===== CX: lock a user to company devices by IP (optional, per user). Safe to re-run =====
create or replace function erp_ip_block(_company uuid,_u text) returns boolean language plpgsql security definer stable as $$
declare L jsonb; U jsonb; ip text := coalesce(erp_req_ip(),''); x text;
begin
  select data->'v' into L from erp_docs where company_id=_company and collection='kv' and id='iplock';
  if L is null or coalesce(L->>'on','')<>'true' then return false; end if;
  U := L->'users'->_u;
  if U is null or coalesce(U->>'on','')<>'true' then return false; end if;
  if ip='' then return false; end if;
  for x in select trim(v) from jsonb_array_elements_text(coalesce(U->'ips','[]'::jsonb)||coalesce(L->'ips','[]'::jsonb)) v loop
    if x='' then continue; end if;
    begin
      if ip::inet <<= x::inet then return false; end if;
    exception when others then if ip=x then return false; end if; end;
  end loop;
  return true;
end $$;
revoke execute on function erp_ip_block(uuid,text) from public, anon, authenticated;
create or replace function erp_my_ip() returns text language sql security definer stable as $$ select coalesce(erp_req_ip(),'') $$;
grant execute on function erp_my_ip() to anon, authenticated;

create or replace function erp_login2(_username text,_password text,_company uuid)
returns json language plpgsql security definer as $$
declare u erp_users; c erp_companies; tok text; un text := lower(trim(coalesce(_username,''))); g text;
begin
  g := erp_login_guard(un); if g is not null then return json_build_object('error',g); end if;
  select * into u from erp_users where username=un and active=true;
  if u.id is null or u.is_super or u.company_id is distinct from _company or u.pass_hash<>crypt(coalesce(_password,''),u.pass_hash) then
    return json_build_object('error','BAD_CREDENTIALS:'||erp_login_failed(un)); end if;
  perform erp_company_here(u.company_id);
  if erp_ip_block(u.company_id,u.username) then return json_build_object('error','IP_BLOCKED:'||coalesce(erp_req_ip(),'')); end if;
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
  if erp_ip_block(u.company_id,u.username) then return json_build_object('error','IP_BLOCKED:'||coalesce(erp_req_ip(),'')); end if;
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
  if erp_ip_block(u.company_id,u.username) then return json_build_object('error','IP_BLOCKED:'||coalesce(erp_req_ip(),'')); end if;
  if u.totp_on then return json_build_object('error','OTP_REQUIRED'); end if;
  delete from erp_login_fails where username=un;
  select * into c from erp_companies where id=u.company_id;
  tok:=encode(gen_random_bytes(24),'hex');
  insert into erp_sessions(token,user_id,company_id) values(tok,u.id,u.company_id);
  return json_build_object('token',tok,'user',json_build_object('id',u.id,'company_id',u.company_id,'name',u.name,'role',u.role,'username',u.username,'is_super',false),
    'company',json_build_object('id',c.id,'name',c.name,'logo',c.logo,'link',c.link,'code',c.code));
end $$;
create or replace function erp_docs_guard() returns trigger language plpgsql security definer as $$
declare r text := coalesce(current_setting('erp.role', true),''); u text := coalesce(current_setting('erp.user', true),'');
  adm boolean; prot text[] := array['permcfg','flow','unvoidUsers','revertUsers','auditcfg','trial','docDays','iplock','prodflow','purchcfg'];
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

-- DA: protect POS/expense/budget settings
create or replace function erp_docs_guard() returns trigger language plpgsql security definer as $$
declare r text := coalesce(current_setting('erp.role', true),''); u text := coalesce(current_setting('erp.user', true),'');
  adm boolean; prot text[] := array['permcfg','flow','unvoidUsers','revertUsers','auditcfg','trial','docDays','iplock','prodflow','purchcfg','posx','expflow','expcats','purchbudget'];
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

-- ===== DD: delta lists (fast remote loading), card-payment note, verified customers, company data purge =====
create index if not exists erp_docs_cu_idx on erp_docs(company_id, collection, updated_at);
create or replace function erp_list_delta(_token text,_collection text,_since timestamptz)
returns json language plpgsql security definer stable as $$
declare me erp_users;
begin
  me := erp_auth(_token);
  return json_build_object('n',(select count(*) from erp_docs where company_id=me.company_id and collection=_collection),
    'rows',coalesce((select json_agg(json_build_object('id',id,'data',case when _collection='product' then data - 'img' else data end,'updated_at',updated_at))
      from erp_docs where company_id=me.company_id and collection=_collection and updated_at > coalesce(_since,'-infinity'::timestamptz)),'[]'::json));
end $$;
create or replace function erp_list_ids(_token text,_collection text)
returns json language plpgsql security definer stable as $$
declare me erp_users;
begin
  me := erp_auth(_token);
  return coalesce((select json_agg(id) from erp_docs where company_id=me.company_id and collection=_collection),'[]'::json);
end $$;
grant execute on function erp_list_delta(text,text,timestamptz) to anon, authenticated;
grant execute on function erp_list_ids(text,text) to anon, authenticated;

create or replace function erp_site_paynote(_company uuid,_tok text,_no text,_pid text,_st text) returns json language plpgsql security definer as $$
declare m text := erp_site_auth(_company,_tok); o jsonb := erp_site_doc(_company,'weborder',_no);
begin
  if o is null or coalesce(o->>'cust','')<>m then raise exception 'NOT_FOUND'; end if;
  if coalesce(o->>'status','')<>'pending_pay' then return json_build_object('ok',true,'status',o->>'status'); end if;
  if coalesce(_pid,'')<>'' then
    perform erp_site_put(_company,'weborder',_no,o || jsonb_build_object('payRef',left(_pid,80),'payStatus',left(coalesce(_st,''),20),'payNoteAt',extract(epoch from now())*1000));
  end if;
  return json_build_object('ok',true);
end $$;
grant execute on function erp_site_paynote(uuid,text,text,text,text) to anon, authenticated;

create or replace function erp_site_verified(_company uuid,_tok text,_m boolean,_e boolean) returns json language plpgsql security definer as $$
declare m text := erp_site_auth(_company,_tok); u jsonb := erp_site_doc(_company,'webcust',m);
begin
  if u is null then raise exception 'NOT_FOUND'; end if;
  perform erp_site_put(_company,'webcust',m,u || jsonb_build_object('mobileVerified',coalesce(_m,false),'emailVerified',coalesce(_e,false),'verifiedAt',extract(epoch from now())*1000));
  return json_build_object('ok',true);
end $$;
grant execute on function erp_site_verified(uuid,text,boolean,boolean) to anon, authenticated;

-- حذف بيانات شركة (كليًا أو جزئيًا) — داخلي فقط: يُستدعى من لوحة المشرف العام أو من مشغّل السيرفر
create or replace function erp_purge_data(_cid uuid,_spec jsonb) returns jsonb language plpgsql security definer as $$
declare n int; r jsonb := '{}'::jsonb; cols text[]; types text[]; pt text[];
begin
  if not exists(select 1 from erp_companies where id=_cid) then raise exception 'NO_COMPANY'; end if;
  cols := array(select jsonb_array_elements_text(coalesce(_spec->'cols','[]'::jsonb)));
  types := array(select jsonb_array_elements_text(coalesce(_spec->'types','[]'::jsonb)));
  pt := array(select jsonb_array_elements_text(coalesce(_spec->'ptypes','[]'::jsonb)));
  if coalesce((_spec->>'all')::boolean,false) then
    delete from erp_docs where company_id=_cid and collection not in ('kv','staff','auditlog');
    get diagnostics n = row_count; return jsonb_build_object('all',n);
  end if;
  if coalesce(array_length(types,1),0)>0 then
    delete from erp_docs where company_id=_cid and collection='invoice' and data->>'type' = any(types);
    get diagnostics n = row_count; r := r || jsonb_build_object('invoices',n);
  end if;
  if coalesce(array_length(pt,1),0)>0 then
    delete from erp_docs where company_id=_cid and collection='party' and data->>'type' = any(pt);
    get diagnostics n = row_count; r := r || jsonb_build_object('parties',n);
  end if;
  if coalesce(array_length(cols,1),0)>0 then
    delete from erp_docs where company_id=_cid and collection = any(cols) and collection not in ('kv','staff','auditlog');
    get diagnostics n = row_count; r := r || jsonb_build_object('docs',n);
  end if;
  return r;
end $$;
revoke all on function erp_purge_data(uuid,jsonb) from public, anon, authenticated;

-- DD: protect payment secret + currency settings
create or replace function erp_docs_guard() returns trigger language plpgsql security definer as $$
declare r text := coalesce(current_setting('erp.role', true),''); u text := coalesce(current_setting('erp.user', true),'');
  adm boolean; prot text[] := array['permcfg','flow','unvoidUsers','revertUsers','auditcfg','trial','docDays','iplock','prodflow','purchcfg','posx','expflow','expcats','purchbudget','paysecret','curcfg'];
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


-- ===== DH: fingerprint enrollment lock (phone attendance) =====
-- fingerprint enrollment lock + phone-attendance settings protection
create or replace function erp_bio_guard() returns trigger language plpgsql security definer as $$
declare r text := coalesce(current_setting('erp.role', true),''); u text := coalesce(current_setting('erp.user', true),'');
  col text; rid text; cid uuid; ap jsonb; isap boolean;
begin
  if TG_OP='DELETE' then col:=OLD.collection; rid:=OLD.id; cid:=OLD.company_id; else col:=NEW.collection; rid:=NEW.id; cid:=NEW.company_id; end if;
  if not (col in ('hr_bio','hr_punch') or (col='kv' and rid='mobatt')) or r in ('','owner') then
    if TG_OP='DELETE' then return OLD; else return NEW; end if;
  end if;
  select data->'approvers' into ap from erp_docs where company_id=cid and collection='kv' and id='mobatt';
  isap := coalesce(jsonb_typeof(ap)='array' and ap ? u, false);
  if col='hr_punch' then
    -- the punch log is append-only for everyone except managers / fingerprint approvers
    if TG_OP='INSERT' or r='manager' or isap then if TG_OP='DELETE' then return OLD; else return NEW; end if; end if;
    raise exception 'FORBIDDEN: سجل البصمات لا يُعدَّل';
  end if;
  if col='kv' then
    if r='manager' or isap then if TG_OP='DELETE' then return OLD; else return NEW; end if; end if;
    raise exception 'FORBIDDEN: إعدادات بصمة الهاتف لمسؤول البصمات فقط';
  end if;
  -- hr_bio: first enrollment is free, any later change / delete only by a fingerprint approver
  if TG_OP='INSERT' or isap then if TG_OP='DELETE' then return OLD; else return NEW; end if; end if;
  raise exception 'BIO_LOCKED: البصمة الأساسية مسجّلة ولا يغيّرها إلا مسؤول البصمات';
end $$;
drop trigger if exists erp_bio_guard on erp_docs;
create trigger erp_bio_guard before insert or update or delete on erp_docs for each row execute function erp_bio_guard();


-- ===== DK: web orders safe under heavy load (no duplicate numbers, no overselling, no lost counters), rate limit, company modules, e-commerce platform connector =====
-- 1) stock check that counts quantities already reserved by open web orders that are not invoiced yet
create or replace function erp_site_reserved(_company uuid,_pid text) returns numeric language sql stable security definer as $$
  select coalesce(sum((x->>'qty')::numeric),0) from erp_docs o, jsonb_array_elements(coalesce(o.data->'items','[]'::jsonb)) x
  where o.company_id=_company and o.collection='weborder' and coalesce(o.data->>'status','') not in ('cancelled','delivered','returned','rejected')
    and coalesce(o.data->>'invId','')='' and x->>'productId'=_pid $$;
create or replace function erp_site_guard(_company uuid,_tok text,_o jsonb) returns void language plpgsql security definer as $$
declare w jsonb; it jsonb; r record; q numeric; res numeric; m text; n int;
begin
  -- one order at a time per company: unique numbers, exact stock, exact statistics
  perform pg_advisory_xact_lock(hashtext(_company::text||':weborder'));
  begin m := erp_site_auth(_company,_tok); exception when others then m := null; end;
  if m is not null then
    select count(*) into n from erp_docs where company_id=_company and collection='weborder' and data->>'cust'=m and updated_at > now()-interval '1 minute';
    if n >= 5 then raise exception 'TOO_MANY: طلبات كثيرة خلال دقيقة — حاول بعد قليل'; end if;
  end if;
  w := erp_site_ok(_company,null);
  if w is null or coalesce(w->>'backorder','')='true' then return; end if;
  for it in select * from jsonb_array_elements(coalesce(_o->'items','[]'::jsonb)) loop
    q := coalesce((it->>'q')::numeric,0); if q<=0 then continue; end if;
    select * into r from erp_site_items(_company,w) i where i.id=it->>'id';
    if r.id is null then continue; end if;
    if r.qty >= 999999 then continue; end if;
    res := erp_site_reserved(_company,r.id);
    if r.qty - res < q then raise exception 'NO_STOCK:%', (r.d->>'name') || case when r.qty-res>0 then ' (المتاح '||trim(to_char(r.qty-res,'FM999999990.##'))||')' else '' end; end if;
  end loop;
end $$;
revoke all on function erp_site_guard(uuid,text,jsonb) from public, anon, authenticated;
create index if not exists erp_docs_weborder_open on erp_docs(company_id) where collection='weborder';
-- inject the guard at the start of the live erp_site_order, whatever version is deployed
do $$ declare src text; begin
  select pg_get_functiondef('erp_site_order(uuid,text,jsonb)'::regprocedure) into src;
  if src is not null and position('erp_site_guard' in src)=0 then
    src := regexp_replace(src, E'\nbegin\n', E'\nbegin\n  perform erp_site_guard(_company,_tok,_o); -- DK\n');
    execute src;
  end if;
end $$;



-- ===== DU: product page, reviews, branches =====
-- ===== DU: website product page (details + gallery + reviews), site rating, branches. Safe to re-run =====
create or replace function erp_site_rev_list(_company uuid,_pid text,_lim int default 50) returns json language sql security definer stable as $$
  select json_build_object(
    'rev',coalesce((select json_agg(json_build_object('id',id,'n',data->>'name','s',(data->>'stars')::int,'t',data->>'text','at',data->'at','r',data->>'reply','ra',data->'replyAt','v',coalesce(data->>'buyer','')='true') order by (data->>'at')::numeric desc)
      from (select id,data from erp_docs where company_id=_company and collection='webrev' and data->>'pid'=_pid and data->>'status'='ok' order by (data->>'at')::numeric desc limit greatest(1,least(coalesce(_lim,50),200))) x),'[]'::json),
    'avg',(select round(avg((data->>'stars')::numeric),2) from erp_docs where company_id=_company and collection='webrev' and data->>'pid'=_pid and data->>'status'='ok'),
    'cnt',(select count(*) from erp_docs where company_id=_company and collection='webrev' and data->>'pid'=_pid and data->>'status'='ok'),
    'dist',(select coalesce(json_object_agg(s,c),'{}'::json) from (select data->>'stars' s,count(*) c from erp_docs where company_id=_company and collection='webrev' and data->>'pid'=_pid and data->>'status'='ok' group by 1) d)) $$;
revoke all on function erp_site_rev_list(uuid,text,int) from public, anon, authenticated;

create or replace function erp_site_pdetail(_company uuid,_id text,_token text default null) returns json language plpgsql security definer stable as $$
declare p jsonb; g jsonb; w jsonb;
begin
  w := erp_site_ok(_company,_token); if w is null then return null; end if;
  select data into p from erp_docs where company_id=_company and collection='product' and id=_id and coalesce(data->>'web','')<>'hide' and coalesce(data->>'active','true')<>'false';
  if p is null then return null; end if;
  select data into g from erp_docs where company_id=_company and collection='pgal' and id=_id;
  return json_build_object('id',_id,'desc',coalesce(nullif(p->>'webDesc',''),p->>'desc',''),'usage',coalesce(p->>'webUsage',''),'specs',coalesce(p->'webSpecs','[]'::jsonb),
    'imgs',coalesce(g->'imgs','[]'::jsonb),'reviews',case when coalesce(w->'rev'->>'on','true')<>'false' then erp_site_rev_list(_company,_id,30) else null end);
end $$;
grant execute on function erp_site_pdetail(uuid,text,text) to anon, authenticated;

create or replace function erp_site_reviews(_company uuid,_pid text,_lim int default 50) returns json language plpgsql security definer stable as $$
begin
  if erp_site_ok(_company,null) is null then return null; end if;
  return erp_site_rev_list(_company,coalesce(_pid,'__site'),_lim);
end $$;
grant execute on function erp_site_reviews(uuid,text,int) to anon, authenticated;

create or replace function erp_site_review(_company uuid,_sid text,_p jsonb) returns json language plpgsql security definer as $$
declare w jsonb; pid text := left(coalesce(_p->>'pid',''),80); st int; nm text; tx text; m text := null; cu jsonb; buyer boolean := false; rid text; status text; now_ms numeric := floor(extract(epoch from now())*1000);
begin
  w := erp_site_ok(_company,null); if w is null then raise exception 'SITE_CLOSED'; end if;
  if coalesce(_sid,'') !~ '^[A-Za-z0-9_-]{12,64}$' then raise exception 'BAD_SID'; end if;
  if pid='' then raise exception 'BAD_PID'; end if;
  if pid='__site' then if coalesce(w->'rev'->>'site','true')='false' then raise exception 'REV_OFF'; end if;
  else
    if coalesce(w->'rev'->>'on','true')='false' then raise exception 'REV_OFF'; end if;
    if not exists(select 1 from erp_docs where company_id=_company and collection='product' and id=pid) then raise exception 'BAD_PID'; end if;
  end if;
  st := least(5,greatest(1,coalesce((_p->>'stars')::int,0))); if coalesce((_p->>'stars')::int,0) not between 1 and 5 then raise exception 'BAD_STARS'; end if;
  nm := left(btrim(coalesce(_p->>'name','')),60); tx := left(btrim(coalesce(_p->>'text','')),1000);
  if coalesce(_p->>'tok','')<>'' then begin m := erp_site_auth(_company,_p->>'tok'); exception when others then m := null; end; end if;
  if m is not null then cu := erp_site_doc(_company,'webcust',m); if nm='' then nm := left(coalesce(cu->>'name',''),60); end if;
    buyer := exists(select 1 from erp_docs where company_id=_company and collection='weborder' and data->>'cust'=m and (pid='__site' or data->'items' @> jsonb_build_array(jsonb_build_object('productId',pid)))); end if;
  if nm='' then nm := 'زائر'; end if;
  if (select count(*) from erp_docs where company_id=_company and collection='webrev' and data->>'sid'=_sid and (data->>'at')::numeric > now_ms-3600000) >= 5 then raise exception 'REV_LIMIT'; end if;
  if exists(select 1 from erp_docs where company_id=_company and collection='webrev' and data->>'sid'=_sid and data->>'pid'=pid and (data->>'at')::numeric > now_ms-86400000) then raise exception 'REV_DUP'; end if;
  status := case when coalesce(w->'rev'->>'auto','false')='true' and (tx='' or length(tx)<400) then 'ok' else 'pending' end;
  rid := 'r'||to_char(clock_timestamp(),'YYMMDDHH24MISS')||substr(md5(random()::text),1,6);
  insert into erp_docs(company_id,collection,id,data,updated_at) values(_company,'webrev',rid,jsonb_build_object('pid',pid,'stars',st,'name',nm,'text',tx,'sid',_sid,'cust',m,'buyer',buyer,'status',status,'at',now_ms),now());
  return json_build_object('ok',true,'status',status);
end $$;
grant execute on function erp_site_review(uuid,text,jsonb) to anon, authenticated;

create or replace function erp_site_branches(_company uuid) returns json language plpgsql security definer stable as $$
begin
  if erp_site_ok(_company,null) is null then return '[]'::json; end if;
  return coalesce((select json_agg(json_build_object('id',id,'name',data->>'name','address',data->>'address','phone',data->>'phone','city',data->>'city','btype',coalesce(data->>'btype',''),'web',data->'web','map',coalesce(data->>'webMap',''),'hours',coalesce(data->>'webHours','')) order by coalesce(data->>'code',''))
    from erp_docs where company_id=_company and collection='branch' and coalesce(data->>'active','true')<>'false'),'[]'::json);
end $$;
grant execute on function erp_site_branches(uuid) to anon, authenticated;
-- ===== DZ: security hardening — configurable lockout (staff freeze / super & store temporary), frozen users list + unfreeze,
-- ===== store login lockout, store password reset by e-mail code (encrypted relay), store price & qty guards, mass-delete guard
create or replace function erp_sec_cfg() returns jsonb language sql stable security definer as $$
  select '{"maxFails":3,"freeze":true,"lockMin":30,"superMaxFails":3,"superLockMin":30,"siteMaxFails":5,"siteLockMin":30,"ipMax":30,"delMax":500}'::jsonb
         || coalesce((select v from erp_platform where k='security'),'{}'::jsonb) $$;
revoke execute on function erp_sec_cfg() from public, anon, authenticated;
create or replace function erp_sec_clean(_c jsonb) returns jsonb language plpgsql immutable as $$
declare o jsonb := '{}'::jsonb; k text;
begin
  foreach k in array array['maxFails','lockMin','superMaxFails','superLockMin','siteMaxFails','siteLockMin','ipMax','delMax'] loop
    if _c ? k then o := o || jsonb_build_object(k, greatest(1, least(100000, coalesce(nullif(_c->>k,'')::int,1)))); end if;
  end loop;
  if _c ? 'freeze' then o := o || jsonb_build_object('freeze', coalesce((_c->>'freeze')::boolean,true)); end if;
  return o;
end $$;
create or replace function erp_sec_cfg_get(_token text) returns json language plpgsql security definer as $$
declare me erp_users; begin me := erp_auth_super(_token); return erp_sec_cfg()::json; end $$;
create or replace function erp_sec_cfg_set(_token text,_cfg jsonb) returns json language plpgsql security definer as $$
declare me erp_users; v jsonb;
begin me := erp_auth_super(_token); v := erp_sec_clean(coalesce(_cfg,'{}'::jsonb));
  insert into erp_platform(k,v) values('security',v) on conflict(k) do update set v=excluded.v; return erp_sec_cfg()::json; end $$;
create or replace function erp_sec_push(_secret text,_cfg jsonb) returns json language plpgsql security definer as $$
declare v jsonb;
begin perform erp_srv_ok(_secret); v := erp_sec_clean(coalesce(_cfg,'{}'::jsonb));
  insert into erp_platform(k,v) values('security',v) on conflict(k) do update set v=excluded.v; return json_build_object('ok',true); end $$;
grant execute on function erp_sec_cfg_get(text) to anon, authenticated;
grant execute on function erp_sec_cfg_set(text,jsonb) to anon, authenticated;
grant execute on function erp_sec_push(text,jsonb) to anon, authenticated;

alter table erp_users add column if not exists frozen_at timestamptz;
alter table erp_users add column if not exists frozen_ip text;
alter table erp_users add column if not exists frozen_n int;

create or replace function erp_login_guard(_u text) returns text language plpgsql security definer as $$
declare c jsonb := erp_sec_cfg(); n int; first_at timestamptz; _ip text := erp_req_ip(); m int; sup boolean := _u like 'super:%'; mx int; lm int;
begin
  delete from erp_login_fails f where f.at < now() - interval '2 days';
  if not sup and exists(select 1 from erp_users where username=_u and frozen_at is not null and not is_super) then return 'FROZEN'; end if;
  mx := greatest(1, coalesce(((case when sup then c->>'superMaxFails' else c->>'maxFails' end))::int,3));
  lm := greatest(1, coalesce(((case when sup then c->>'superLockMin' else c->>'lockMin' end))::int,30));
  select count(*), min(f.at) into n, first_at from erp_login_fails f where f.username=_u and f.at > now() - make_interval(mins=>lm);
  if n >= mx then m := greatest(1, ceil(extract(epoch from (first_at + make_interval(mins=>lm) - now()))/60)::int); return 'LOCKED:'||m; end if;
  if _ip<>'' then
    select count(*), min(f.at) into n, first_at from erp_login_fails f where f.ip=_ip and f.at > now() - interval '15 minutes';
    if n >= greatest(5,coalesce((c->>'ipMax')::int,30)) then m := greatest(1, ceil(extract(epoch from (first_at + interval '15 minutes' - now()))/60)::int); return 'LOCKED:'||m; end if;
  end if;
  return null;
end $$;
create or replace function erp_login_failed(_u text) returns int language plpgsql security definer as $$
declare c jsonb := erp_sec_cfg(); n int; sup boolean := _u like 'super:%'; mx int; lm int;
begin
  insert into erp_login_fails(username,ip) values(_u, erp_req_ip());
  mx := greatest(1, coalesce(((case when sup then c->>'superMaxFails' else c->>'maxFails' end))::int,3));
  lm := greatest(1, coalesce(((case when sup then c->>'superLockMin' else c->>'lockMin' end))::int,30));
  select count(*) into n from erp_login_fails f where f.username=_u and f.at > now() - make_interval(mins=>lm);
  if not sup and coalesce((c->>'freeze')::boolean,true) and n >= mx then
    update erp_users set frozen_at=now(), frozen_ip=erp_req_ip(), frozen_n=n where username=_u and not is_super and frozen_at is null;
  end if;
  return greatest(0, mx - n);
end $$;
revoke execute on function erp_login_guard(text) from public, anon, authenticated;
revoke execute on function erp_login_failed(text) from public, anon, authenticated;

create or replace function erp_users_frozen(_token text) returns json language plpgsql security definer as $$
declare me erp_users;
begin me := erp_auth(_token); if me.role not in ('owner','manager') then raise exception 'FORBIDDEN'; end if;
  return coalesce((select json_agg(json_build_object('username',username,'name',name,'role',role,'at',frozen_at,'ip',frozen_ip,'n',frozen_n) order by frozen_at desc)
    from erp_users where company_id=me.company_id and frozen_at is not null),'[]'::json);
end $$;
create or replace function erp_user_unfreeze(_token text,_username text,_newpass text default '') returns json language plpgsql security definer as $$
declare me erp_users; un text := lower(trim(coalesce(_username,''))); np text := coalesce(_newpass,''); k int;
begin me := erp_auth(_token); if me.role not in ('owner','manager') then raise exception 'FORBIDDEN'; end if;
  if np<>'' and length(np)<4 then raise exception 'PASS_SHORT'; end if;
  update erp_users set frozen_at=null, frozen_ip=null, frozen_n=null,
         pass_hash = case when np<>'' then crypt(np,gen_salt('bf')) else pass_hash end
   where company_id=me.company_id and username=un and not is_super;
  get diagnostics k = row_count; if k=0 then raise exception 'NOT_FOUND'; end if;
  delete from erp_login_fails where username=un;
  if np<>'' then insert into erp_staff_pw(company_id,username,pw) values(me.company_id,un,np) on conflict(company_id,username) do update set pw=excluded.pw, at=now(); end if;
  return json_build_object('ok',true);
end $$;
grant execute on function erp_users_frozen(text) to anon, authenticated;
grant execute on function erp_user_unfreeze(text,text,text) to anon, authenticated;

-- store: login lockout (returns an error object so the failed attempt is recorded)
create or replace function erp_site_login(_company uuid,_mobile text,_pass text) returns json language plpgsql security definer as $$
declare m text := erp_site_norm(_mobile); u jsonb; c jsonb := erp_sec_cfg(); k text; n int; first_at timestamptz; mx int; lm int;
begin
  if erp_site_ok(_company,null) is null then raise exception 'SITE_CLOSED'; end if;
  k := 'site:'||_company::text||':'||m; mx := greatest(1,coalesce((c->>'siteMaxFails')::int,5)); lm := greatest(1,coalesce((c->>'siteLockMin')::int,30));
  select count(*), min(at) into n, first_at from erp_login_fails where username=k and at > now()-make_interval(mins=>lm);
  if n >= mx then return json_build_object('error','LOCKED:'||greatest(1,ceil(extract(epoch from (first_at+make_interval(mins=>lm)-now()))/60)::int)); end if;
  u := erp_site_doc(_company,'webcust',m);
  if u is null or u->>'ph' <> crypt(coalesce(_pass,''),u->>'ph') or coalesce(u->>'blocked','')='true' then
    insert into erp_login_fails(username,ip) values(k,erp_req_ip());
    return json_build_object('error','BAD_CREDENTIALS:'||greatest(0,mx-n-1)); end if;
  delete from erp_login_fails where username=k;
  return erp_site_sess(_company,m);
end $$;
grant execute on function erp_site_login(uuid,text,text) to anon, authenticated;

-- store: forgot password — a complex one-time code; the code reaches the main server only encrypted (it e-mails it)
create or replace function erp_site_forgot(_company uuid,_mobile text) returns json language plpgsql security definer as $$
declare m text := erp_site_norm(_mobile); u jsonb; e text; code text; k text; n int; cn text; ln text;
  pub text := $PUB$
-----BEGIN PGP PUBLIC KEY BLOCK-----

mQENBGsomm8BCADPGBhqMuUhfXymP80QBYeNOlm6EzK2Nd1triKn9yK3XSi+lulm
S/XV2V+T4fK5+PDgbvadrIOiYy9hh9lEOe0i7v2R7Nl/qn0GWaEEmxdfzwPUQIH/
dHF7DyrGoHbpS1kxDmbCtYCbYAPnNpcD4FiQgzhIdHBtWc1b58sY4zCZOmHjO4Ps
0f/ns6VMGHhyZU308iX1rQ0GkhU5BSYIh32HQLioH65nHST2g3UCJ3fJ56nRZnO/
/uyLEMsgE10SPNVZnbrh7aoDyyKMJX8wBNHqrRUfz4+d9JlueVWBd2L0TdpIOTo/
GH2/2liRFsiBqV+Ifd+SF4lrYUNPcKyPcJ1FABEBAAG0EVNobzNlYiBNYWlsIFJl
bGF5iQFSBBMBCgA8FiEEQefnTbHW+xSpT3ks36whum0nPBAFAmsomm8DGy8EBQsJ
CAcCAiICBhUKCQgLAgQWAgMBAh4HAheAAAoJEN+sIbptJzwQMDQH/iq8fh+hz7/9
b/0o491Ia9+AUvSxfM80DMYtl3pcvm12q5CkYe3/87G17cO60foPA6a7s2J0vQ3g
OHOquKX3K8ibDqtKhZokLbKqTO1k+sUcNIX6oMPOuJV8cjMA3S//PPr5DcxSBeub
XDdB1p3DNhlPTYrg7KIx4y7rSDTvYB6rF4cDGfqqYFLV0DR7f8pdejH7RPpQTDkK
qknqIn/2JOgvY0PYtd5AQ4ofEFnbivDr9MUsy0xPfvNQ4OhrrmIc8cTiF7EVPzMQ
y8gAYVtWEUTP9N3XxNsWKjjeNYXtHgyBYvFIjkicj2m70E300XSIx5HEAxDvrx44
UeRUTOG90a25AQ0EayiabwEIAOyUT+wJnIudKlSf8cvkg9SVBI//s2+Vp1nvoq+n
TrvpB2koVSyQgz7knR92OZh0OSqdH0/uGdPocfR2vYYGL0kqj4lHSxus97T/sxzi
N8ktPXL5CdmDy4XztDKna5m2KJ45iWkBab3vjOBO/TnwNSvMlTKDQU16/dZYk2pH
8X5hX7zApC045m3cnjsj4c+b+AyeHXyu6ssqXuy9Y7r+fINX+NUB2d3S3t0iAGve
JEHo1MfAJug7LyupPqnSOK4itIk2PQWY4LnIc3RE7fris+2ffmXF6O6DGDW+rsCf
bV5SxxuP7T0k5yXl44IEFejYw/4tL4fQ3iReJWZgmFoKP08AEQEAAYkCbAQYAQoA
IBYhBEHn502x1vsUqU95LN+sIbptJzwQBQJrKJpvAhsuAUAJEN+sIbptJzwQwHQg
BBkBCgAdFiEEhNS6yZLkfScvhHvLof7R4Ocd3x8FAmsomm8ACgkQof7R4Ocd3x/o
cgf8CUAVf1EuIMPK++8pQc4jPtieXPk0xzGUheMHQPYgN6PyVdjXBGzq4Cuh2Yw4
KqwmbvHraxstzwFU0AKKhl26QJ0qvX61uhix6F9irsHSs3EtkNPS+Uzl5qcaYu9k
ttG6e8zN2VKubnO6opk4ggVdY0HshA/Q2KJL9lI54SbkfjYj5JMg5CuqaHttoSXq
Fgbpb1fkRT56mFwLenmxLZsu57t+zpNP3fTFYpV6zcHYAsKK+Iak90VV35yNLZWn
zEWN4At8iChykRPw+UC/tGLkLkX0/UgMadjaXCtIstTZJoQhqOL0+tgiv9Zyd17Q
N98QjqadkXh5bJVHhzCYX3pIQ5PMCAC+eq5LD4CLllxeWWDlFyw6kI/rxrab5gWr
IwCFnBBYHfk8a7aODQfJYyor+fEt32JA7mFuxRE0yn6fNfsrb4kNK/dZAUNTX3d6
GUdI9vo2lUwJA9UGLBC/lCIkbPZrQwBWoqRuuSvmu9aFiiPh8WSJu7RuuG1o5kqs
biDCbYM/yg5c3rbiCjhuNdPy/N4/MOXBdu9ux3MeKmuGEpMK9DHg9Y4UFhL308Wc
SZwB6vftCXznx9BZx4EaC+aD9W0KK84osiaMOvDNdw5OBSer6conR6kN8b3lvXRB
om7Kxb57sSjxryIDNPgVQgkbuXp6Wu/xQheKFt5d67p+obkRy8xG
=Pqsj
-----END PGP PUBLIC KEY BLOCK-----
$PUB$;
begin
  if erp_site_ok(_company,null) is null then raise exception 'SITE_CLOSED'; end if;
  k := 'sitefp:'||_company::text||':'||m;
  select count(*) into n from erp_login_fails where username=k and at > now()-interval '1 hour'; if n >= 3 then return json_build_object('error','FP_LIMIT'); end if;
  insert into erp_login_fails(username,ip) values(k,erp_req_ip());
  u := erp_site_doc(_company,'webcust',m); e := lower(trim(coalesce(u->>'email','')));
  if u is null or e !~ '^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$' then return json_build_object('error','FP_NOEMAIL'); end if;
  code := upper(substr(regexp_replace(encode(gen_random_bytes(16),'base64'),'[^A-Za-z2-9]','','g'),1,4))||'-'||upper(substr(regexp_replace(encode(gen_random_bytes(16),'base64'),'[^A-Za-z2-9]','','g'),1,4));
  code := translate(code,'O0I1L','QZJ7K');
  perform erp_site_put(_company,'webcust',m,u||jsonb_build_object('fpHash',crypt(code,gen_salt('bf')),'fpExp',extract(epoch from now()+interval '15 minutes')*1000,'fpTries',0));
  select name, link into cn, ln from erp_companies where id=_company;
  return json_build_object('masked', regexp_replace(e,'^(.)[^@]*@(.)[^.]*(\..*)$','\1***@\2***\3'),
    'box', encode(pgp_pub_encrypt(json_build_object('to',e,'code',code,'co',coalesce(cn,''),'link',coalesce(ln,''),'ts',floor(extract(epoch from now())))::text, dearmor(pub)),'base64'));
end $$;
create or replace function erp_site_reset(_company uuid,_mobile text,_code text,_pass text) returns json language plpgsql security definer as $$
declare m text := erp_site_norm(_mobile); u jsonb; t int; cd text := upper(regexp_replace(coalesce(_code,''),'\s','','g'));
begin
  if erp_site_ok(_company,null) is null then raise exception 'SITE_CLOSED'; end if;
  if length(coalesce(_pass,''))<6 then return json_build_object('error','PASS_SHORT'); end if;
  u := erp_site_doc(_company,'webcust',m);
  if u is null or coalesce(u->>'fpHash','')='' or coalesce((u->>'fpExp')::numeric,0) < extract(epoch from now())*1000 then return json_build_object('error','FP_EXPIRED'); end if;
  t := coalesce((u->>'fpTries')::int,0); if t >= 5 then return json_build_object('error','FP_TRIES'); end if;
  if position('-' in cd)=0 and length(cd)=8 then cd := left(cd,4)||'-'||right(cd,4); end if;
  if u->>'fpHash' <> crypt(cd,u->>'fpHash') then perform erp_site_put(_company,'webcust',m,u||jsonb_build_object('fpTries',t+1)); return json_build_object('error','FP_WRONG:'||(4-t)); end if;
  perform erp_site_put(_company,'webcust',m,(u - 'fpHash' - 'fpExp' - 'fpTries')||jsonb_build_object('ph',crypt(_pass,gen_salt('bf')),'pwAt',extract(epoch from now())*1000));
  delete from erp_login_fails where username='site:'||_company::text||':'||m;
  return erp_site_sess(_company,m);
end $$;
grant execute on function erp_site_forgot(uuid,text) to anon, authenticated;
grant execute on function erp_site_reset(uuid,text,text,text) to anon, authenticated;

-- main server: decrypt and e-mail the reset code (private key lives only on the main server)
create or replace function erp_mail_relay(_box text) returns json language plpgsql security definer as $$
declare pk text := (select v->>'priv' from erp_platform where k='mailrelay_priv'); j jsonb; to_ text; n int; rid bigint;
begin
  if pk is null then return json_build_object('error','RELAY_OFF'); end if;
  begin j := pgp_pub_decrypt(decode(_box,'base64'),dearmor(pk))::jsonb; exception when others then return json_build_object('error','BAD_BOX'); end;
  if abs(extract(epoch from now()) - coalesce((j->>'ts')::numeric,0)) > 600 then return json_build_object('error','BOX_OLD'); end if;
  to_ := lower(trim(coalesce(j->>'to','')));
  select count(*) into n from erp_login_fails where username='relay:'||to_ and at > now()-interval '1 hour'; if n >= 4 then return json_build_object('error','FP_LIMIT'); end if;
  insert into erp_login_fails(username,ip) values('relay:'||to_, erp_req_ip());
  rid := erp_msg_send('email', erp_msg_norm('email',to_), 'رمز استعادة كلمة المرور: '||coalesce(j->>'code','')||E'\n'||coalesce(j->>'co','')||E'\nصالح لمدة 15 دقيقة لمرة واحدة. إذا لم تطلب ذلك تجاهل الرسالة ولا تشارك الرمز مع أحد.', coalesce(j->>'code',''), 'استعادة كلمة المرور — '||coalesce(j->>'co',''));
  return json_build_object('ok',true);
end $$;
grant execute on function erp_mail_relay(text) to anon, authenticated;

-- store: price & quantity guards (no zero-price buying, whole quantities only, sane limits)
create or replace function erp_site_price(_company uuid,w jsonb,m text,_o jsonb) returns jsonb language plpgsql security definer stable as $$
declare it jsonb; r record; items jsonb := '[]'::jsonb; sub numeric := 0; cp jsonb; disc numeric := 0; fd numeric := 0; fo jsonb; cats jsonb := coalesce(w->'ship'->'freeCats','[]'::jsonb); q numeric; nIt int := 0;
begin
  for it in select * from jsonb_array_elements(coalesce(_o->'items','[]'::jsonb)) loop
    nIt := nIt+1; if nIt > 200 then raise exception 'TOO_MANY_ITEMS'; end if;
    select * into r from erp_site_items(_company,w) i where i.id=it->>'id';
    if r.id is null then raise exception 'ITEM_GONE:%',it->>'id'; end if;
    begin q := coalesce((it->>'q')::numeric,0); exception when others then raise exception 'BAD_QTY'; end;
    if q<=0 then continue; end if;
    if q <> trunc(q) or q > 9999 then raise exception 'BAD_QTY'; end if;
    if coalesce(r.price,0) <= 0 then raise exception 'NO_PRICE:%',r.d->>'name'; end if;
    if coalesce(w->>'backorder','')<>'true' and r.qty < q then raise exception 'NO_STOCK:%',r.d->>'name'; end if;
    items := items || jsonb_build_object('productId',r.id,'name',r.d->>'name','sku',r.d->>'sku','qty',q,'price',r.price,'taxable',coalesce(r.d->>'taxable','true')<>'false','offer',r.offer,
      'freeShip',coalesce(r.d->>'freeShip','')='true' or (coalesce(r.d->>'category','')<>'' and cats ? (r.d->>'category')));
    sub := sub + r.price*q;
  end loop;
  if jsonb_array_length(items)=0 then raise exception 'EMPTY'; end if;
  cp := erp_site_coupon_calc(_company,w,_o->>'coupon',sub,m); if cp is not null then disc := least(sub,greatest(0,(cp->>'disc')::numeric)); end if;
  fo := w->'first';
  if m is not null and coalesce(fo->>'on','')='true' and sub >= coalesce((fo->>'min')::numeric,0) and (cp is null or coalesce(fo->>'combine','')='true')
     and not exists(select 1 from erp_docs where company_id=_company and collection='weborder' and data->>'cust'=m and coalesce(data->>'status','')<>'cancelled') then
    fd := case when fo->>'type'='v' then coalesce((fo->>'value')::numeric,0) else round(sub*coalesce((fo->>'value')::numeric,0)/100,2) end;
    if coalesce((fo->>'cap')::numeric,0)>0 then fd := least(fd,(fo->>'cap')::numeric); end if;
    fd := greatest(0,least(fd,sub-disc)); disc := disc+fd;
  end if;
  return jsonb_build_object('items',items,'sub',sub,'disc',disc,'fd',fd,'cp',cp);
end $$;
revoke execute on function erp_site_price(uuid,jsonb,text,jsonb) from public, anon, authenticated;

-- mass-delete guard: a non-owner deleting hundreds of records in minutes is stopped
create table if not exists erp_del_rate(id bigserial primary key, company_id uuid, username text, at timestamptz not null default now());
alter table erp_del_rate enable row level security;
create index if not exists erp_del_rate_u on erp_del_rate(company_id, username, at);
create or replace function erp_docs_delrate() returns trigger language plpgsql security definer as $$
declare r text := coalesce(current_setting('erp.role', true),''); u text := coalesce(current_setting('erp.user', true),''); n int; mx int;
begin
  if r in ('','owner') or u='' then return OLD; end if;
  insert into erp_del_rate(company_id,username) values(OLD.company_id,u);
  mx := greatest(20, coalesce((erp_sec_cfg()->>'delMax')::int,500));
  select count(*) into n from erp_del_rate where company_id=OLD.company_id and username=u and at > now()-interval '10 minutes';
  if n > mx then raise exception 'RATE_LIMIT_DELETE'; end if;
  if random() < 0.01 then delete from erp_del_rate where at < now()-interval '1 day'; end if;
  return OLD;
end $$;
drop trigger if exists erp_docs_delrate on erp_docs;
create trigger erp_docs_delrate before delete on erp_docs for each row execute function erp_docs_delrate();
-- remote server commands: backup restore-verification and cloud keep-alive switch (main server only; skipped elsewhere)
do $d$ declare f text; begin select pg_get_functiondef(p.oid) into f from pg_proc p where proname='erp_server_cmd_add' limit 1;
  if f is not null and position('verify_backup' in f)=0 and position('''g_reboot''' in f)>0 then
    f := replace(f,'''g_reboot''','''g_reboot'',''verify_backup'',''keepalive_on'',''keepalive_off'''); execute f; end if; end $d$;
select 'dz_security_ok' as status;
-- ===== EA: fast product lookup for the phone apps (labels / receiving / stocktake) without downloading the whole catalog
create index if not exists erp_docs_prod_sku on erp_docs (company_id, (data->>'sku')) where collection='product';
create index if not exists erp_docs_prod_code on erp_docs (company_id, (data->>'code')) where collection='product';
create index if not exists erp_docs_prod_bcs on erp_docs using gin ((data->'barcodes')) where collection='product';
create or replace function erp_prod_find(_token text,_q text,_limit int default 20) returns json language plpgsql security definer stable as $$
declare me erp_users; q text := trim(coalesce(_q,'')); r json; lim int := greatest(1,least(coalesce(_limit,20),100));
begin
  me := erp_auth(_token);
  if q='' then return '[]'::json; end if;
  -- 1) exact barcode / code (indexed)
  select json_agg(json_build_object('id',id,'data',data - 'img','updated_at',updated_at)) into r from (
    select id,data,updated_at from erp_docs where company_id=me.company_id and collection='product'
      and (data->>'sku'=q or data->>'code'=q or data->'barcodes' ? q) limit lim) x;
  if r is not null then return r; end if;
  -- 2) name / partial code
  select json_agg(json_build_object('id',id,'data',data - 'img','updated_at',updated_at)) into r from (
    select id,data,updated_at from erp_docs where company_id=me.company_id and collection='product'
      and coalesce(data->>'active','true')<>'false'
      and (data->>'name' ilike '%'||q||'%' or data->>'nameEn' ilike '%'||q||'%' or (length(q)>=5 and data->>'sku' like '%'||q))
    order by (data->>'name' ilike q||'%') desc, length(data->>'name') limit lim) x;
  return coalesce(r,'[]'::json);
end $$;
grant execute on function erp_prod_find(text,text,int) to anon, authenticated;
-- POS app login screen background, chosen by the super admin per company ('*' = default for all companies)
create or replace function erp_posbg_get(_company text) returns json language sql stable security definer as $$
  select coalesce((select v from erp_platform where k='posbg:'||coalesce(_company,'')),(select v from erp_platform where k='posbg:*'),'{}'::jsonb)::json $$;
create or replace function erp_posbg_set(_token text,_company text,_v jsonb) returns json language plpgsql security definer as $$
declare me erp_users;
begin me := erp_auth_super(_token);
  if _v is null or coalesce(_v->>'img','')='' and coalesce(_v->>'color','')='' then delete from erp_platform where k='posbg:'||coalesce(_company,'*'); return json_build_object('ok',true,'removed',true); end if;
  if length(_v::text) > 1500000 then raise exception 'IMAGE_TOO_LARGE'; end if;
  insert into erp_platform(k,v) values('posbg:'||coalesce(_company,'*'),_v) on conflict(k) do update set v=excluded.v; return json_build_object('ok',true);
end $$;
grant execute on function erp_posbg_get(text) to anon, authenticated;
grant execute on function erp_posbg_set(text,text,jsonb) to anon, authenticated;
select 'ea_ok' as status;
-- ===== EB: fast dashboard — all dashboard figures are computed on the server and only small daily totals travel to the browser
create or replace function erp_num(t text) returns numeric language sql immutable parallel safe as $$
  select case when t ~ '^\s*-?[0-9]+(\.[0-9]+)?([eE][-+]?[0-9]+)?\s*$' then t::numeric end $$;
create index if not exists erp_docs_inv_date on erp_docs (company_id, erp_num(data->>'date')) where collection='invoice';
create index if not exists erp_docs_vch_date on erp_docs (company_id, erp_num(data->>'date')) where collection='voucher';

create or replace function erp_dash(_token text,_from int,_to int) returns json language plpgsql stable security definer as $$
declare me erp_users; c uuid; r json;
begin
  me := erp_auth(_token); c := me.company_id;
  with p as (select id, erp_num(data->>'cost') cost from erp_docs where company_id=c and collection='product'),
  ivs as (
    select erp_num(d->>'date')::int dt, coalesce(d->>'branchId','') br, d->>'type' t, d,
           coalesce(erp_num(d->>'discount'),0) disc, coalesce(erp_num(d->>'tax'),0) tax, coalesce(erp_num(d->>'paid'),0) paid,
           (select coalesce(sum(coalesce(erp_num(x->>'qty'),0)*coalesce(erp_num(x->>'price'),0)),0)
              from jsonb_array_elements(case when jsonb_typeof(d->'items')='array' then d->'items' else '[]'::jsonb end) x) sub
    from (select data d from erp_docs where company_id=c and collection='invoice'
            and erp_num(data->>'date') between _from and _to
            and (data->>'type' in ('POS','POSRETURN') or data->>'status'='confirmed')) q),
  ln as (
    select s.dt, s.br, case when s.t in ('SALE','POS') then 1 else -1 end sg,
           coalesce(erp_num(x->>'qty'),0) q,
           coalesce(erp_num(x->>'qty'),0)*coalesce(erp_num(x->>'price'),0) g, s.sub, s.disc,
           coalesce(nullif(erp_num(x->>'cost'),0), pr.cost, 0) uc
    from ivs s cross join lateral jsonb_array_elements(case when jsonb_typeof(s.d->'items')='array' then s.d->'items' else '[]'::jsonb end) x
    left join p pr on pr.id = x->>'productId'
    where s.t in ('SALE','POS','SRETURN','POSRETURN')),
  la as (
    select dt, br,
      sum(sg*(g - case when sub<>0 then disc*g/sub else 0 end)) sales,
      sum(sg*q*uc) cost,
      sum(case when sg>0 then q else 0 end) qty,
      sum(case when sg<0 then g - case when sub<>0 then disc*g/sub else 0 end else 0 end) ret
    from ln group by dt, br),
  ia as (
    select dt, br,
      sum(case when t in ('SALE','POS') then tax when t in ('SRETURN','POSRETURN') then -tax else 0 end) tax,
      count(*) filter (where t in ('SALE','POS')) cnt,
      count(*) filter (where t='POS') pos,
      sum(case when t in ('SALE','POS','PRETURN') then paid else 0 end) col,
      sum(case when t in ('SRETURN','POSRETURN','PURCHASE') then paid else 0 end) pout,
      sum(case when t='PURCHASE' then sub-disc when t='PRETURN' then -(sub-disc) else 0 end) purch
    from ivs group by dt, br),
  dd as (
    select coalesce(ia.dt,la.dt) dt, coalesce(ia.br,la.br) br,
      round(coalesce(la.sales,0),2) sales, round(coalesce(la.cost,0),2) cost, round(coalesce(ia.purch,0),2) purch, round(coalesce(la.ret,0),2) ret,
      round(coalesce(ia.col,0),2) col, round(coalesce(ia.pout,0),2) pout, coalesce(ia.cnt,0) cnt, coalesce(ia.pos,0) pos, round(coalesce(la.qty,0),3) qty, round(coalesce(ia.tax,0),2) tax
    from ia full join la on la.dt=ia.dt and la.br=ia.br),
  vd as (
    select erp_num(data->>'date')::int dt,
      round(sum(case when data->>'kind'='RECEIPT' then coalesce(erp_num(data->>'amount'),0) else 0 end),2) rc,
      round(sum(case when data->>'kind'='PAYMENT' then coalesce(erp_num(data->>'amount'),0) else 0 end),2) py
    from erp_docs where company_id=c and collection='voucher' and erp_num(data->>'date') between _from and _to group by 1),
  nc as (
    select floor(erp_num(data->>'createdAt')/86400000)::int dt, count(*) n
    from erp_docs where company_id=c and collection='party' and coalesce(data->>'type','')<>'SUPPLIER'
      and erp_num(data->>'createdAt') between _from::numeric*86400000 and (_to::numeric+1)*86400000 group by 1)
  select json_build_object(
    'from',_from,'to',_to,
    'days',coalesce((select json_agg(json_build_array(dt,br,sales,cost,purch,ret,col,pout,cnt,pos,qty,tax)) from dd),'[]'::json),
    'vch',coalesce((select json_agg(json_build_array(dt,rc,py)) from vd),'[]'::json),
    'newc',coalesce((select json_agg(json_build_array(dt,n)) from nc),'[]'::json)) into r;
  return r;
end $$;

create or replace function erp_dash_extra(_token text,_a int,_b int,_branch text,_types text[]) returns json language plpgsql stable security definer as $$
declare me erp_users; c uuid; t int := floor(extract(epoch from now())/86400); r json;
begin
  me := erp_auth(_token); c := me.company_id;
  with inv as (select id, data d from erp_docs where company_id=c and collection='invoice'
                 and erp_num(data->>'date') between _a and _b
                 and (data->>'type'='POS' or (data->>'type'='SALE' and data->>'status'='confirmed'))
                 and (coalesce(_branch,'')='' or coalesce(data->>'branchId','')=_branch)),
  lines as (select coalesce(nullif(x->>'productId',''), x->>'name') k, max(x->>'name') nm, sum(coalesce(erp_num(x->>'qty'),0)) qty,
                   sum(coalesce(erp_num(x->>'qty'),0)*coalesce(erp_num(x->>'price'),0)) val
            from inv cross join lateral jsonb_array_elements(case when jsonb_typeof(d->'items')='array' then d->'items' else '[]'::jsonb end) x group by 1),
  brs as (select coalesce(d->>'branchId','') br, sum(coalesce(erp_num(d->>'subtotal'),0)-coalesce(erp_num(d->>'discount'),0)) v from inv group by 1),
  pr as (select data d from erp_docs where company_id=c and collection='product')
  select json_build_object(
    'topP',coalesce((select json_agg(json_build_array(k,nm,qty,val) order by val desc) from (select * from lines order by val desc limit 6) z),'[]'::json),
    'topB',coalesce((select json_agg(json_build_array(br,v)) from brs),'[]'::json),
    'low',(select count(*) from pr where coalesce(d->>'track','true')<>'false' and coalesce(erp_num(d->>'min'),0)>0 and coalesce(erp_num(d->>'stock'),0)<=coalesce(erp_num(d->>'min'),0)),
    'invVal',(select round(coalesce(sum(greatest(0,coalesce(erp_num(d->>'stock'),0))*coalesce(erp_num(d->>'cost'),0)),0),2) from pr where coalesce(d->>'track','true')<>'false'),
    'prods',(select count(*) from pr),
    'draft',(select count(*) from erp_docs where company_id=c and collection='invoice' and data->>'type' = any(coalesce(_types,'{}'::text[]))
               and coalesce(data->>'status','') not in ('','confirmed','draft')),
    'overdue',(select count(*) from erp_docs where company_id=c and collection='invoice' and data->>'type'='SALE' and data->>'status'='confirmed'
               and erp_num(data->>'date') < t-60 and coalesce(erp_num(data->>'total'),0)-coalesce(erp_num(data->>'paid'),0)>0.01),
    'recent',coalesce((select json_agg(json_build_object('_id',id,'no',data->>'no','type',data->>'type','date',erp_num(data->>'date'),'total',erp_num(data->>'total'),'status',data->>'status','createdAt',erp_num(data->>'createdAt')) order by erp_num(data->>'createdAt') desc nulls last)
               from (select id,data from erp_docs where company_id=c and collection='invoice' order by updated_at desc limit 300) z
               where z.id in (select id from (select id,data from erp_docs where company_id=c and collection='invoice' order by updated_at desc limit 300) y order by erp_num(y.data->>'createdAt') desc nulls last limit 8)),'[]'::json)
  ) into r;
  return r;
end $$;
grant execute on function erp_dash(text,int,int) to anon, authenticated;
grant execute on function erp_dash_extra(text,int,int,text,text[]) to anon, authenticated;
select 'eb_ok' as status;

-- ===== EF: public QR menu (restaurants/cafes). Safe to re-run =====
create or replace function erp_menu_get(_company uuid) returns json language plpgsql security definer stable as $$
declare m jsonb;
begin
  select data->'v' into m from erp_docs where company_id=_company and collection='kv' and id='menucfg';
  if m is null or coalesce(m->>'on','')<>'true' then return json_build_object('ok',false); end if;
  return json_build_object('ok',true,'cfg',m,
    'cur',(select data->'v' from erp_docs where company_id=_company and collection='kv' and id='currency'),
    'items',(select coalesce(json_agg(json_build_object('id',p.id,'name',p.data->>'name','en',p.data->>'nameEn',
        'price',coalesce(nullif(p.data->>'price','')::numeric,0),'cat',coalesce(p.data->>'category',''),
        'desc',coalesce(p.data->>'menuDesc',p.data->>'webDesc'),'img',(coalesce(p.data->>'hasImg','')='true' or (p.data ? 'img')),
        'cal',p.data->>'cal','tag',p.data->>'menuTag') order by p.data->>'name'),'[]'::json)
      from erp_docs p where p.company_id=_company and p.collection='product'
        and coalesce(p.data->>'active','true')<>'false' and coalesce(p.data->>'raw','false')<>'true'
        and coalesce(p.data->>'menu','')<>'hide'
        and (jsonb_array_length(coalesce(m->'cats','[]'::jsonb))=0 or (m->'cats') ? coalesce(p.data->>'category',''))));
end $$;
create or replace function erp_menu_imgs(_company uuid,_ids text[]) returns json language plpgsql security definer stable as $$
begin
  if not exists(select 1 from erp_docs where company_id=_company and collection='kv' and id='menucfg' and coalesce(data->'v'->>'on','')='true' and coalesce(data->'v'->>'imgs','true')<>'false') then return '[]'::json; end if;
  return coalesce((select json_agg(json_build_object('id',p.id,'img',coalesce(i.data->>'img',p.data->>'img'))) from erp_docs p
     left join erp_docs i on i.company_id=p.company_id and i.collection='pimg' and i.id=p.id
     where p.company_id=_company and p.collection='product' and p.id = any(_ids[1:40]) and coalesce(p.data->>'menu','')<>'hide'),'[]'::json);
end $$;
grant execute on function erp_menu_get(uuid) to anon, authenticated;
grant execute on function erp_menu_imgs(uuid,text[]) to anon, authenticated;
select 'ef_ok';

-- ===== EK: company business classification (type / activity / sector) — main server only. Safe to re-run =====
create table if not exists erp_company_meta(company_id uuid primary key, meta jsonb not null default '{}'::jsonb, updated_at timestamptz not null default now(), updated_by text);
alter table erp_company_meta enable row level security;
create or replace function erp_company_meta_set(_token text,_company uuid,_meta jsonb) returns json language plpgsql security definer as $$
declare me erp_users;
begin
  me := erp_auth_super(_token);
  insert into erp_company_meta(company_id,meta,updated_at,updated_by) values(_company,coalesce(_meta,'{}'::jsonb),now(),me.username)
  on conflict (company_id) do update set meta=excluded.meta,updated_at=now(),updated_by=excluded.updated_by;
  return json_build_object('ok',true);
end $$;
create or replace function erp_company_meta_all(_token text) returns json language plpgsql security definer stable as $$
declare me erp_users;
begin
  me := erp_auth_super(_token);
  return coalesce((select json_object_agg(company_id::text, meta || jsonb_build_object('_at',updated_at)) from erp_company_meta),'{}'::json);
end $$;
create or replace function erp_company_meta_get(_company uuid) returns json language sql security definer stable as $$
  select coalesce((select meta::json from erp_company_meta where company_id=_company),'{}'::json);
$$;
grant execute on function erp_company_meta_set(text,uuid,jsonb) to anon, authenticated;
grant execute on function erp_company_meta_all(text) to anon, authenticated;
grant execute on function erp_company_meta_get(uuid) to anon, authenticated;
select 'ek_ok';

-- ===== EO: internal controls enforced by the database (period close, stock freeze for stocktaking, approval limits by amount)
-- The settings live in the company kv document 'ctl' (written from «الإعدادات ← الضوابط والرقابة الداخلية»).
-- Checks run only for requests made by a signed-in user (erp.role is set by erp_auth); server-to-server sync and moves are not affected.
create or replace function erp_docs_ctl() returns trigger language plpgsql security definer as $$
declare r text := coalesce(current_setting('erp.role', true),''); u text := coalesce(current_setting('erp.user', true),'');
  cfg jsonb; lk jsonb; fz jsonb; lm jsonb; d_new numeric; d_old numeric; lday int; t text; st_new text; st_old text;
  amt numeric; lim numeric; br text[]; fb jsonb; stock_t text[] := array['SALE','PURCHASE','SRETURN','PRETURN','POSRETURN','RECEIVE','ADJIN','ADJOUT','TRANSFER','MFG','POS','CREQ'];
begin
  if r='' then return NEW; end if;
  -- only the owner or a manager may change the controls themselves
  if NEW.collection='kv' and NEW.id='ctl' then
    if r not in ('owner','manager') then raise exception 'FORBIDDEN'; end if;
    if r='manager' and TG_OP='UPDATE' and ((NEW.data->'v') - 'freeze') is distinct from ((OLD.data->'v') - 'freeze') then raise exception 'FORBIDDEN'; end if;
    return NEW;
  end if;
  if NEW.collection not in ('invoice','voucher','journal') then return NEW; end if;
  if TG_OP='UPDATE' and NEW.data=OLD.data then return NEW; end if;
  select data->'v' into cfg from erp_docs where company_id=NEW.company_id and collection='kv' and id='ctl';
  if cfg is null then return NEW; end if;
  t := coalesce(NEW.data->>'type', NEW.data->>'kind', '');
  -- 1) accounting period close
  lk := cfg->'lock';
  if coalesce((lk->>'on')::boolean,false) and coalesce(lk->>'until','')<>'' and not (coalesce((lk->>'ownerBypass')::boolean,false) and r='owner') then
    lday := (lk->>'until')::date - date '1970-01-01';
    begin d_new := nullif(NEW.data->>'date','')::numeric; exception when others then d_new := null; end;
    if TG_OP='UPDATE' then begin d_old := nullif(OLD.data->>'date','')::numeric; exception when others then d_old := null; end; end if;
    if (d_new is not null and d_new<=lday) or (d_old is not null and d_old<=lday) then raise exception 'PERIOD_LOCKED:%', lk->>'until'; end if;
  end if;
  -- 2) stock freeze for stocktaking
  fz := cfg->'freeze';
  if NEW.collection='invoice' and coalesce((fz->>'on')::boolean,false) and t=any(stock_t)
     and not (t in ('ADJIN','ADJOUT') and coalesce((fz->>'allowAdj')::boolean,true) and (NEW.data->>'srcType'='ANNCOUNT' or coalesce((NEW.data->>'fromCount')::boolean,false))) then
    fb := coalesce(fz->'branches','[]'::jsonb);
    br := array[NEW.data->>'branchId', NEW.data->>'fromBranch', NEW.data->>'toBranch'];
    if jsonb_array_length(fb)=0 or exists(select 1 from jsonb_array_elements_text(fb) x where x=any(br)) then raise exception 'STOCK_FROZEN'; end if;
  end if;
  -- 3) approval limits by amount (owner has no limit)
  lm := cfg->'limits';
  if coalesce((lm->>'on')::boolean,false) and r<>'owner' and NEW.collection in ('invoice','voucher','journal') then
    st_new := coalesce(NEW.data->>'status','draft'); st_old := case when TG_OP='UPDATE' then coalesce(OLD.data->>'status','draft') else 'draft' end;
    if st_new is distinct from st_old and (st_new='confirmed' or (coalesce((lm->>'allSteps')::boolean,false) and st_new in ('submitted','reviewed','accountReviewed','posted')))
       and (jsonb_array_length(coalesce(lm->'types','[]'::jsonb))=0 or (lm->'types') ? (case when NEW.collection='journal' then 'JE' else t end)) then
      begin amt := coalesce(nullif(NEW.data->>'total','')::numeric, nullif(NEW.data->>'amount','')::numeric, 0); exception when others then amt := 0; end;
      begin
        lim := coalesce(nullif(lm->'users'->>u,'')::numeric, nullif(lm->'role'->>r,'')::numeric, nullif(lm->>'def','')::numeric);
      exception when others then lim := null; end;
      if lim is not null and amt>lim then raise exception 'APPROVAL_LIMIT:%', lim; end if;
    end if;
  end if;
  return NEW;
end $$;
drop trigger if exists erp_docs_ctl on erp_docs;
create trigger erp_docs_ctl before insert or update on erp_docs for each row execute function erp_docs_ctl();
select 'eo_ctl_ok' as status;

-- ===== EX: table QR ordering =====
-- ===== EX: table QR ordering — the guest orders from the menu of their table; prices are taken from the products on the server, never from the browser
create or replace function erp_menu_order(_company uuid,_table text,_items jsonb,_note text default '',_name text default '') returns json language plpgsql security definer as $$
declare cfg jsonb; tax numeric; it jsonb; p jsonb; items jsonb := '[]'::jsonb; sub numeric := 0; vat numeric := 0; q numeric; pr numeric; no text; n int; tok text; recent int; nowms numeric := floor(extract(epoch from now())*1000);
begin
  select data->'v' into cfg from erp_docs where company_id=_company and collection='kv' and id='menucfg';
  if cfg is null or coalesce(cfg->>'on','')<>'true' or coalesce(cfg->>'tableOrder','')<>'true' then raise exception 'MENU_ORDER_OFF'; end if;
  _table := left(btrim(coalesce(_table,'')),20);
  if _table='' then raise exception 'NO_TABLE'; end if;
  if jsonb_array_length(coalesce(cfg->'tables','[]'::jsonb))>0 and not ((cfg->'tables') ? _table) then raise exception 'NO_TABLE'; end if;
  if jsonb_typeof(_items)<>'array' or jsonb_array_length(_items)=0 or jsonb_array_length(_items)>60 then raise exception 'BAD_ITEMS'; end if;
  select count(*) into recent from erp_docs where company_id=_company and collection='tableorder' and data->>'table'=_table and coalesce((data->>'at')::numeric,0) > nowms-120000;
  if recent>=5 then raise exception 'TOO_MANY'; end if;
  tax := coalesce((select (data->>'v')::numeric from erp_docs where company_id=_company and collection='kv' and id='tax'),0);
  for it in select * from jsonb_array_elements(_items) loop
    select data into p from erp_docs where company_id=_company and collection='product' and id=(it->>'id');
    if p is null or coalesce(p->>'active','true')='false' or coalesce(p->>'menu','')='hide' then continue; end if;
    q := least(greatest(round(coalesce(nullif(it->>'qty','')::numeric,1)),1),50);
    pr := coalesce(nullif(p->>'price','')::numeric,0);
    items := items || jsonb_build_array(jsonb_build_object('productId',it->>'id','name',p->>'name','qty',q,'price',pr,'taxable',coalesce(p->>'taxable','true')<>'false','note',left(coalesce(it->>'note',''),120)));
    sub := sub + q*pr;
    if coalesce(p->>'taxable','true')<>'false' then vat := vat + q*pr*tax/100; end if;
  end loop;
  if jsonb_array_length(items)=0 then raise exception 'BAD_ITEMS'; end if;
  vat := round(vat,2);
  select count(*)+1 into n from erp_docs where company_id=_company and collection='tableorder';
  no := 'TO-'||lpad(n::text,5,'0');
  while exists(select 1 from erp_docs where company_id=_company and collection='tableorder' and id=no) loop n := n+1; no := 'TO-'||lpad(n::text,5,'0'); end loop;
  tok := md5(random()::text||clock_timestamp()::text||no);
  perform erp_site_put(_company,'tableorder',no,jsonb_build_object('no',no,'table',_table,'items',items,'sub',round(sub,2),'vat',vat,'total',round(sub+vat,2),
    'note',left(coalesce(_note,''),300),'name',left(coalesce(_name,''),60),'status','new','tok',tok,'at',nowms,'log',jsonb_build_array(jsonb_build_object('s','new','at',nowms))));
  return json_build_object('no',no,'tok',tok,'sub',round(sub,2),'vat',vat,'total',round(sub+vat,2),'items',jsonb_array_length(items));
end $$;
create or replace function erp_menu_order_status(_company uuid,_no text,_tok text) returns json language plpgsql security definer stable as $$
declare d jsonb;
begin
  select data into d from erp_docs where company_id=_company and collection='tableorder' and id=_no;
  if d is null or coalesce(d->>'tok','')<>coalesce(_tok,'') then return json_build_object('ok',false); end if;
  return json_build_object('ok',true,'no',d->>'no','table',d->>'table','status',d->>'status','total',d->'total','sub',d->'sub','vat',d->'vat','items',d->'items','log',d->'log','paid',coalesce(d->>'paid','false'));
end $$;
grant execute on function erp_menu_order(uuid,text,jsonb,text,text) to anon, authenticated;
grant execute on function erp_menu_order_status(uuid,text,text) to anon, authenticated;
select 'ex_menu_order_ok' as status;


-- ===== FC: password reset by e-mail / SMS for program users and shop customers + public-site load protection (cache, stampede guard, time limits) =====
alter table erp_users add column if not exists fp_hash text;
alter table erp_users add column if not exists fp_exp timestamptz;
alter table erp_users add column if not exists fp_tries int not null default 0;
create index if not exists erp_login_fails_ua on erp_login_fails(username, at);

-- which reset channels the company allows (shown on the login screen before signing in)
create or replace function erp_pwreset_opts(_company uuid) returns json language plpgsql security definer stable as $$
declare c jsonb := coalesce((select data->'v' from erp_docs where company_id=_company and collection='kv' and id='pwreset'),'{}'::jsonb);
begin
  return json_build_object('email',coalesce(c->>'email','true')<>'false','sms',coalesce(c->>'sms','false')='true','siteSms',coalesce(c->>'siteSms','false')='true');
end $$;
grant execute on function erp_pwreset_opts(uuid) to anon, authenticated;

create or replace function erp_user_forgot(_company uuid,_username text,_ch text default 'email') returns json language plpgsql security definer as $$
declare un text := lower(trim(coalesce(_username,''))); u erp_users; s jsonb; cfg jsonb; dest text; code text; n int; cn text; ch text := case when _ch='sms' then 'sms' else 'email' end;
  pub text := $PUB$
-----BEGIN PGP PUBLIC KEY BLOCK-----

mQENBGsomm8BCADPGBhqMuUhfXymP80QBYeNOlm6EzK2Nd1triKn9yK3XSi+lulm
S/XV2V+T4fK5+PDgbvadrIOiYy9hh9lEOe0i7v2R7Nl/qn0GWaEEmxdfzwPUQIH/
dHF7DyrGoHbpS1kxDmbCtYCbYAPnNpcD4FiQgzhIdHBtWc1b58sY4zCZOmHjO4Ps
0f/ns6VMGHhyZU308iX1rQ0GkhU5BSYIh32HQLioH65nHST2g3UCJ3fJ56nRZnO/
/uyLEMsgE10SPNVZnbrh7aoDyyKMJX8wBNHqrRUfz4+d9JlueVWBd2L0TdpIOTo/
GH2/2liRFsiBqV+Ifd+SF4lrYUNPcKyPcJ1FABEBAAG0EVNobzNlYiBNYWlsIFJl
bGF5iQFSBBMBCgA8FiEEQefnTbHW+xSpT3ks36whum0nPBAFAmsomm8DGy8EBQsJ
CAcCAiICBhUKCQgLAgQWAgMBAh4HAheAAAoJEN+sIbptJzwQMDQH/iq8fh+hz7/9
b/0o491Ia9+AUvSxfM80DMYtl3pcvm12q5CkYe3/87G17cO60foPA6a7s2J0vQ3g
OHOquKX3K8ibDqtKhZokLbKqTO1k+sUcNIX6oMPOuJV8cjMA3S//PPr5DcxSBeub
XDdB1p3DNhlPTYrg7KIx4y7rSDTvYB6rF4cDGfqqYFLV0DR7f8pdejH7RPpQTDkK
qknqIn/2JOgvY0PYtd5AQ4ofEFnbivDr9MUsy0xPfvNQ4OhrrmIc8cTiF7EVPzMQ
y8gAYVtWEUTP9N3XxNsWKjjeNYXtHgyBYvFIjkicj2m70E300XSIx5HEAxDvrx44
UeRUTOG90a25AQ0EayiabwEIAOyUT+wJnIudKlSf8cvkg9SVBI//s2+Vp1nvoq+n
TrvpB2koVSyQgz7knR92OZh0OSqdH0/uGdPocfR2vYYGL0kqj4lHSxus97T/sxzi
N8ktPXL5CdmDy4XztDKna5m2KJ45iWkBab3vjOBO/TnwNSvMlTKDQU16/dZYk2pH
8X5hX7zApC045m3cnjsj4c+b+AyeHXyu6ssqXuy9Y7r+fINX+NUB2d3S3t0iAGve
JEHo1MfAJug7LyupPqnSOK4itIk2PQWY4LnIc3RE7fris+2ffmXF6O6DGDW+rsCf
bV5SxxuP7T0k5yXl44IEFejYw/4tL4fQ3iReJWZgmFoKP08AEQEAAYkCbAQYAQoA
IBYhBEHn502x1vsUqU95LN+sIbptJzwQBQJrKJpvAhsuAUAJEN+sIbptJzwQwHQg
BBkBCgAdFiEEhNS6yZLkfScvhHvLof7R4Ocd3x8FAmsomm8ACgkQof7R4Ocd3x/o
cgf8CUAVf1EuIMPK++8pQc4jPtieXPk0xzGUheMHQPYgN6PyVdjXBGzq4Cuh2Yw4
KqwmbvHraxstzwFU0AKKhl26QJ0qvX61uhix6F9irsHSs3EtkNPS+Uzl5qcaYu9k
ttG6e8zN2VKubnO6opk4ggVdY0HshA/Q2KJL9lI54SbkfjYj5JMg5CuqaHttoSXq
Fgbpb1fkRT56mFwLenmxLZsu57t+zpNP3fTFYpV6zcHYAsKK+Iak90VV35yNLZWn
zEWN4At8iChykRPw+UC/tGLkLkX0/UgMadjaXCtIstTZJoQhqOL0+tgiv9Zyd17Q
N98QjqadkXh5bJVHhzCYX3pIQ5PMCAC+eq5LD4CLllxeWWDlFyw6kI/rxrab5gWr
IwCFnBBYHfk8a7aODQfJYyor+fEt32JA7mFuxRE0yn6fNfsrb4kNK/dZAUNTX3d6
GUdI9vo2lUwJA9UGLBC/lCIkbPZrQwBWoqRuuSvmu9aFiiPh8WSJu7RuuG1o5kqs
biDCbYM/yg5c3rbiCjhuNdPy/N4/MOXBdu9ux3MeKmuGEpMK9DHg9Y4UFhL308Wc
SZwB6vftCXznx9BZx4EaC+aD9W0KK84osiaMOvDNdw5OBSer6conR6kN8b3lvXRB
om7Kxb57sSjxryIDNPgVQgkbuXp6Wu/xQheKFt5d67p+obkRy8xG
=Pqsj
-----END PGP PUBLIC KEY BLOCK-----
$PUB$;
begin
  if un='' then return json_build_object('error','FP_NOUSER'); end if;
  select count(*) into n from erp_login_fails where username='ufp:'||un and at > now()-interval '1 hour'; if n >= 4 then return json_build_object('error','FP_LIMIT'); end if;
  select count(*) into n from erp_login_fails where username like 'ufp:%' and ip=erp_req_ip() and at > now()-interval '1 hour'; if n >= 15 then return json_build_object('error','FP_LIMIT'); end if;
  insert into erp_login_fails(username,ip) values('ufp:'||un,erp_req_ip());
  cfg := coalesce((select data->'v' from erp_docs where company_id=_company and collection='kv' and id='pwreset'),'{}'::jsonb);
  if (ch='sms' and coalesce(cfg->>'sms','false')<>'true') or (ch='email' and coalesce(cfg->>'email','true')='false') then return json_build_object('error','FP_CH_OFF'); end if;
  select * into u from erp_users where username=un and active=true and company_id=_company and not coalesce(is_super,false);
  if u.id is null then return json_build_object('error','FP_NOCONTACT'); end if;
  s := (select data from erp_docs where company_id=_company and collection='staff' and id=un);
  if ch='email' then dest := lower(trim(coalesce(s->>'email','')));
    if dest !~ '^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$' then return json_build_object('error','FP_NOCONTACT'); end if;
  else dest := regexp_replace(translate(coalesce(s->>'phone',''),'٠١٢٣٤٥٦٧٨٩','0123456789'),'\D','','g');
    if length(dest) < 9 then return json_build_object('error','FP_NOCONTACT'); end if; end if;
  code := lpad((((('x'||encode(gen_random_bytes(4),'hex'))::bit(32)::bigint) % 1000000))::text,6,'0');
  update erp_users set fp_hash=crypt(code,gen_salt('bf')), fp_exp=now()+interval '15 minutes', fp_tries=0 where id=u.id;
  select name into cn from erp_companies where id=_company;
  return json_build_object('ch',ch,'masked',case when ch='email' then regexp_replace(dest,'^(.)[^@]*@(.)[^.]*(\..*)$','\1***@\2***\3') else '••••••'||right(dest,3) end,
    'box',encode(pgp_pub_encrypt(json_build_object('ch',ch,'to',dest,'code',code,'co',coalesce(cn,''),'user',un,'kind','user','ts',floor(extract(epoch from now())))::text, dearmor(pub)),'base64'));
end $$;
create or replace function erp_user_reset(_company uuid,_username text,_code text,_pass text) returns json language plpgsql security definer as $$
declare un text := lower(trim(coalesce(_username,''))); u erp_users; cd text := regexp_replace(translate(coalesce(_code,''),'٠١٢٣٤٥٦٧٨٩','0123456789'),'\D','','g');
begin
  if length(coalesce(_pass,'')) < 6 then return json_build_object('error','PASS_SHORT'); end if;
  select * into u from erp_users where username=un and active=true and company_id=_company and not coalesce(is_super,false);
  if u.id is null or u.fp_hash is null or u.fp_exp < now() then return json_build_object('error','FP_EXPIRED'); end if;
  if coalesce(u.fp_tries,0) >= 5 then return json_build_object('error','FP_TRIES'); end if;
  if u.fp_hash <> crypt(cd,u.fp_hash) then update erp_users set fp_tries=coalesce(fp_tries,0)+1 where id=u.id; return json_build_object('error','FP_WRONG:'||(4-coalesce(u.fp_tries,0))); end if;
  update erp_users set pass_hash=crypt(_pass,gen_salt('bf')), fp_hash=null, fp_exp=null, fp_tries=0, frozen_at=null where id=u.id;
  delete from erp_login_fails where username=un;
  delete from erp_sessions where user_id=u.id;
  return json_build_object('ok',true);
end $$;
grant execute on function erp_user_forgot(uuid,text,text) to anon, authenticated;
grant execute on function erp_user_reset(uuid,text,text,text) to anon, authenticated;

-- shop customers: code by SMS to the registered mobile (when the company enables it); reset uses erp_site_reset
create or replace function erp_site_forgot_sms(_company uuid,_mobile text) returns json language plpgsql security definer as $$
declare m text := erp_site_norm(_mobile); u jsonb; code text; k text; n int; cn text; cfg jsonb;
  pub text := $PUB$
-----BEGIN PGP PUBLIC KEY BLOCK-----

mQENBGsomm8BCADPGBhqMuUhfXymP80QBYeNOlm6EzK2Nd1triKn9yK3XSi+lulm
S/XV2V+T4fK5+PDgbvadrIOiYy9hh9lEOe0i7v2R7Nl/qn0GWaEEmxdfzwPUQIH/
dHF7DyrGoHbpS1kxDmbCtYCbYAPnNpcD4FiQgzhIdHBtWc1b58sY4zCZOmHjO4Ps
0f/ns6VMGHhyZU308iX1rQ0GkhU5BSYIh32HQLioH65nHST2g3UCJ3fJ56nRZnO/
/uyLEMsgE10SPNVZnbrh7aoDyyKMJX8wBNHqrRUfz4+d9JlueVWBd2L0TdpIOTo/
GH2/2liRFsiBqV+Ifd+SF4lrYUNPcKyPcJ1FABEBAAG0EVNobzNlYiBNYWlsIFJl
bGF5iQFSBBMBCgA8FiEEQefnTbHW+xSpT3ks36whum0nPBAFAmsomm8DGy8EBQsJ
CAcCAiICBhUKCQgLAgQWAgMBAh4HAheAAAoJEN+sIbptJzwQMDQH/iq8fh+hz7/9
b/0o491Ia9+AUvSxfM80DMYtl3pcvm12q5CkYe3/87G17cO60foPA6a7s2J0vQ3g
OHOquKX3K8ibDqtKhZokLbKqTO1k+sUcNIX6oMPOuJV8cjMA3S//PPr5DcxSBeub
XDdB1p3DNhlPTYrg7KIx4y7rSDTvYB6rF4cDGfqqYFLV0DR7f8pdejH7RPpQTDkK
qknqIn/2JOgvY0PYtd5AQ4ofEFnbivDr9MUsy0xPfvNQ4OhrrmIc8cTiF7EVPzMQ
y8gAYVtWEUTP9N3XxNsWKjjeNYXtHgyBYvFIjkicj2m70E300XSIx5HEAxDvrx44
UeRUTOG90a25AQ0EayiabwEIAOyUT+wJnIudKlSf8cvkg9SVBI//s2+Vp1nvoq+n
TrvpB2koVSyQgz7knR92OZh0OSqdH0/uGdPocfR2vYYGL0kqj4lHSxus97T/sxzi
N8ktPXL5CdmDy4XztDKna5m2KJ45iWkBab3vjOBO/TnwNSvMlTKDQU16/dZYk2pH
8X5hX7zApC045m3cnjsj4c+b+AyeHXyu6ssqXuy9Y7r+fINX+NUB2d3S3t0iAGve
JEHo1MfAJug7LyupPqnSOK4itIk2PQWY4LnIc3RE7fris+2ffmXF6O6DGDW+rsCf
bV5SxxuP7T0k5yXl44IEFejYw/4tL4fQ3iReJWZgmFoKP08AEQEAAYkCbAQYAQoA
IBYhBEHn502x1vsUqU95LN+sIbptJzwQBQJrKJpvAhsuAUAJEN+sIbptJzwQwHQg
BBkBCgAdFiEEhNS6yZLkfScvhHvLof7R4Ocd3x8FAmsomm8ACgkQof7R4Ocd3x/o
cgf8CUAVf1EuIMPK++8pQc4jPtieXPk0xzGUheMHQPYgN6PyVdjXBGzq4Cuh2Yw4
KqwmbvHraxstzwFU0AKKhl26QJ0qvX61uhix6F9irsHSs3EtkNPS+Uzl5qcaYu9k
ttG6e8zN2VKubnO6opk4ggVdY0HshA/Q2KJL9lI54SbkfjYj5JMg5CuqaHttoSXq
Fgbpb1fkRT56mFwLenmxLZsu57t+zpNP3fTFYpV6zcHYAsKK+Iak90VV35yNLZWn
zEWN4At8iChykRPw+UC/tGLkLkX0/UgMadjaXCtIstTZJoQhqOL0+tgiv9Zyd17Q
N98QjqadkXh5bJVHhzCYX3pIQ5PMCAC+eq5LD4CLllxeWWDlFyw6kI/rxrab5gWr
IwCFnBBYHfk8a7aODQfJYyor+fEt32JA7mFuxRE0yn6fNfsrb4kNK/dZAUNTX3d6
GUdI9vo2lUwJA9UGLBC/lCIkbPZrQwBWoqRuuSvmu9aFiiPh8WSJu7RuuG1o5kqs
biDCbYM/yg5c3rbiCjhuNdPy/N4/MOXBdu9ux3MeKmuGEpMK9DHg9Y4UFhL308Wc
SZwB6vftCXznx9BZx4EaC+aD9W0KK84osiaMOvDNdw5OBSer6conR6kN8b3lvXRB
om7Kxb57sSjxryIDNPgVQgkbuXp6Wu/xQheKFt5d67p+obkRy8xG
=Pqsj
-----END PGP PUBLIC KEY BLOCK-----
$PUB$;
begin
  if erp_site_ok(_company,null) is null then raise exception 'SITE_CLOSED'; end if;
  cfg := coalesce((select data->'v' from erp_docs where company_id=_company and collection='kv' and id='pwreset'),'{}'::jsonb);
  if coalesce(cfg->>'siteSms','false')<>'true' then return json_build_object('error','FP_CH_OFF'); end if;
  k := 'sitefp:'||_company::text||':'||m;
  select count(*) into n from erp_login_fails where username=k and at > now()-interval '1 hour'; if n >= 3 then return json_build_object('error','FP_LIMIT'); end if;
  insert into erp_login_fails(username,ip) values(k,erp_req_ip());
  u := erp_site_doc(_company,'webcust',m); if u is null then return json_build_object('error','FP_NOUSER'); end if;
  code := lpad((((('x'||encode(gen_random_bytes(4),'hex'))::bit(32)::bigint) % 1000000))::text,6,'0');
  perform erp_site_put(_company,'webcust',m,u||jsonb_build_object('fpHash',crypt(code,gen_salt('bf')),'fpExp',extract(epoch from now()+interval '15 minutes')*1000,'fpTries',0));
  select name into cn from erp_companies where id=_company;
  return json_build_object('masked','••••••'||right(m,3),'box',encode(pgp_pub_encrypt(json_build_object('ch','sms','to',m,'code',code,'co',coalesce(cn,''),'kind','site','ts',floor(extract(epoch from now())))::text, dearmor(pub)),'base64'));
end $$;
grant execute on function erp_site_forgot_sms(uuid,text) to anon, authenticated;

-- public site load protection: shared 60-second cache of the anonymous home payload & catalogue pages, one rebuild at a time (others get the last copy)
create unlogged table if not exists erp_site_cache(company_id uuid not null, k text not null, v json, at timestamptz not null default now(), primary key(company_id,k));
alter table erp_site_cache enable row level security; revoke all on erp_site_cache from anon, authenticated;
create or replace function erp_site_cached(_company uuid,_k text,_ttl int,_fn text,_p jsonb) returns json language plpgsql security definer as $$
declare r record; res json;
begin
  select c.v as val, c.at as at into r from erp_site_cache c where c.company_id=_company and c.k=_k;
  if r.val is not null and r.at > now() - make_interval(secs => _ttl) then return r.val; end if;
  if r.val is not null and not pg_try_advisory_xact_lock(hashtext(_company::text||_k)) then return r.val; end if;
  if _fn='get2' then res := erp_site_get2(_company,null); else res := erp_site_list(_company,_p,null); end if;
  insert into erp_site_cache as c(company_id,k,v,at) values(_company,_k,res,now()) on conflict(company_id,k) do update set v=excluded.v, at=excluded.at;
  if random() < 0.005 then delete from erp_site_cache where at < now()-interval '2 hours'; end if;
  return res;
end $$;
create or replace function erp_site_get2c(_company uuid) returns json language sql security definer as $$ select erp_site_cached(_company,'get2',60,'get2',null) $$;
create or replace function erp_site_listc(_company uuid,_p jsonb) returns json language sql security definer as $$ select erp_site_cached(_company,'l:'||md5(coalesce(_p,'{}'::jsonb)::text),45,'list',_p) $$;
create or replace function erp_site_cache_clear(_token text) returns json language plpgsql security definer as $$
declare me erp_users; begin me := erp_auth(_token); delete from erp_site_cache where company_id=me.company_id; return json_build_object('ok',true); end $$;
grant execute on function erp_site_get2c(uuid) to anon, authenticated;
grant execute on function erp_site_listc(uuid,jsonb) to anon, authenticated;
grant execute on function erp_site_cache_clear(text) to authenticated, anon;
revoke execute on function erp_site_cached(uuid,text,int,text,jsonb) from public, anon, authenticated;
-- time limits so a traffic spike can never pile up endless queries
do $$ begin
  begin alter function erp_site_get2c(uuid) set statement_timeout = '12s'; exception when others then null; end;
  begin alter function erp_site_listc(uuid,jsonb) set statement_timeout = '12s'; exception when others then null; end;
  begin alter function erp_site_list(uuid,jsonb,text) set statement_timeout = '15s'; exception when others then null; end;
  begin alter function erp_site_track(uuid,jsonb) set statement_timeout = '5s'; exception when others then null; end;
end $$;
select 'fc_server_ok' as status;

-- ===== FE: stored user passwords (staff.pw) are returned only to the owner; other roles never receive them and cannot wipe them =====
create or replace function erp_doc_view(_role text,_collection text,_data jsonb) returns jsonb language sql immutable as $$
  select case when _collection='product' then _data - 'img' when _collection='staff' and coalesce(_role,'')<>'owner' then _data - 'pw' else _data end $$;
create or replace function erp_list(_token text,_collection text)
returns json language plpgsql security definer stable as $$
declare me erp_users;
begin
  me := erp_auth(_token);
  return coalesce((select json_agg(json_build_object('id',id,'data',erp_doc_view(me.role,_collection,data),'updated_at',updated_at) order by updated_at desc)
    from erp_docs where company_id = me.company_id and collection = _collection),'[]'::json);
end $$;
create or replace function erp_get_many(_token text,_collection text,_ids text[])
returns json language plpgsql security definer stable as $$
declare me erp_users;
begin
  me := erp_auth(_token);
  return coalesce((select json_agg(json_build_object('id',id,'data',case when _collection='staff' and coalesce(me.role,'')<>'owner' then data - 'pw' else data end))
    from erp_docs where company_id=me.company_id and collection=_collection and id = any(_ids)),'[]'::json);
end $$;
create or replace function erp_list_delta(_token text,_collection text,_since timestamptz)
returns json language plpgsql security definer stable as $$
declare me erp_users;
begin
  me := erp_auth(_token);
  return json_build_object('n',(select count(*) from erp_docs where company_id=me.company_id and collection=_collection),
    'rows',coalesce((select json_agg(json_build_object('id',id,'data',erp_doc_view(me.role,_collection,data),'updated_at',updated_at))
      from erp_docs where company_id=me.company_id and collection=_collection and updated_at > coalesce(_since,'-infinity'::timestamptz)),'[]'::json));
end $$;
-- a save without the password keeps the stored one
create or replace function erp_staff_pw_keep() returns trigger language plpgsql as $$
begin
  if new.collection='staff' and tg_op='UPDATE' and not (new.data ? 'pw') and (old.data ? 'pw') then new.data := new.data || jsonb_build_object('pw',old.data->'pw'); end if;
  return new;
end $$;
drop trigger if exists erp_staff_pw_keep on erp_docs;
create trigger erp_staff_pw_keep before update on erp_docs for each row when (new.collection='staff') execute function erp_staff_pw_keep();
grant execute on function erp_list(text,text) to anon, authenticated;
grant execute on function erp_get_many(text,text,text[]) to anon, authenticated;
grant execute on function erp_list_delta(text,text,timestamptz) to anon, authenticated;
select 'fe_ok' as status;

-- ===== GQ: table QR — call the waiter / ask for the bill / online payment note (guest side, validated by the order token) =====
create or replace function erp_menu_call(_company uuid,_table text,_kind text,_no text default '',_tok text default '') returns json language plpgsql security definer as $$
declare cfg jsonb; recent int; nowms numeric := floor(extract(epoch from now())*1000); xid text; o jsonb;
begin
  select data->'v' into cfg from erp_docs where company_id=_company and collection='kv' and id='menucfg';
  if cfg is null or coalesce(cfg->>'on','')<>'true' or coalesce(cfg->>'tableOrder','')<>'true' then raise exception 'MENU_ORDER_OFF'; end if;
  _table := left(btrim(coalesce(_table,'')),20);
  if _table='' then raise exception 'NO_TABLE'; end if;
  if jsonb_array_length(coalesce(cfg->'tables','[]'::jsonb))>0 and not ((cfg->'tables') ? _table) then raise exception 'NO_TABLE'; end if;
  _kind := case when _kind in ('waiter','bill','pay') then _kind else 'waiter' end;
  if coalesce(_no,'')<>'' then
    select data into o from erp_docs where company_id=_company and collection='tableorder' and id=_no;
    if o is null or coalesce(o->>'tok','')<>coalesce(_tok,'') then _no := ''; end if;
  end if;
  select count(*) into recent from erp_docs where company_id=_company and collection='tablecall' and data->>'table'=_table and data->>'kind'=_kind and coalesce((data->>'at')::numeric,0) > nowms-90000;
  if recent>=1 then return json_build_object('ok',true,'dup',true); end if;
  xid := 'TC-'||nowms::bigint||'-'||substr(md5(random()::text),1,4);
  perform erp_site_put(_company,'tablecall',xid,jsonb_build_object('table',_table,'kind',_kind,'no',coalesce(_no,''),'at',nowms,'status','new'));
  return json_build_object('ok',true);
end $$;
grant execute on function erp_menu_call(uuid,text,text,text,text) to anon, authenticated;

create or replace function erp_menu_paynote(_company uuid,_no text,_tok text,_pid text,_st text default '') returns json language plpgsql security definer as $$
declare o jsonb; nowms numeric := floor(extract(epoch from now())*1000);
begin
  select data into o from erp_docs where company_id=_company and collection='tableorder' and id=_no;
  if o is null or coalesce(o->>'tok','')<>coalesce(_tok,'') then raise exception 'NOT_FOUND'; end if;
  if coalesce(o->>'status','') in ('paid','cancelled') then return json_build_object('ok',true,'status',o->>'status'); end if;
  if coalesce(_pid,'')<>'' and coalesce(o->>'payVerified','')<>'true' then
    perform erp_site_put(_company,'tableorder',_no,o || jsonb_build_object('payRef',left(_pid,80),'payStatus',left(coalesce(_st,''),20),'payNoteAt',nowms));
    perform erp_site_put(_company,'tablecall','TC-'||nowms::bigint||'-p',jsonb_build_object('table',o->>'table','kind','pay','no',_no,'at',nowms,'status','new'));
  end if;
  return json_build_object('ok',true);
end $$;
grant execute on function erp_menu_paynote(uuid,text,text,text,text) to anon, authenticated;

-- ===== GT: delivery platforms (HungerStation, Keeta, Jahez, Talabat, Mrsool…) — incoming orders through an integration webhook =====
-- body: {"_k":"<channel key>","_o":{"id":"…","items":[{"code"|"sku"|"name"|"id":"…","qty":1,"price":12,"note":"…","options":[{"name":"…","price":2,"qty":1}]}],
--        "total":0,"customer":"…","phone":"…","type":"delivery|pickup","payment":"prepaid|cash","note":"…"}}
create or replace function erp_agg_in(_k text,_o jsonb) returns json language plpgsql security definer as $$
declare cid uuid; cfg jsonb; ch jsonb; it jsonb; op jsonb; p record; items jsonb := '[]'::jsonb; sub numeric := 0; q numeric; pr numeric; ext text; xid text; nowms numeric := floor(extract(epoch from now())*1000); nm text; mk numeric; incl boolean; tax numeric;
begin
  if coalesce(_k,'')='' or length(_k)<16 then raise exception 'BAD_KEY'; end if;
  select d.company_id, d.data->'v' into cid, cfg from erp_docs d where d.collection='kv' and d.id='aggcfg' and (d.data->'v'->'channels') @> jsonb_build_array(jsonb_build_object('key',_k)) limit 1;
  if cid is null then raise exception 'BAD_KEY'; end if;
  select x into ch from jsonb_array_elements(cfg->'channels') x where x->>'key'=_k limit 1;
  if coalesce(ch->>'on','true')='false' then raise exception 'CHANNEL_OFF'; end if;
  if jsonb_typeof(_o->'items')<>'array' or jsonb_array_length(_o->'items')=0 or jsonb_array_length(_o->'items')>80 then raise exception 'BAD_ITEMS'; end if;
  ext := left(coalesce(nullif(_o->>'id',''),nullif(_o->>'order_id',''),nullif(_o->>'number',''),md5(_o::text)),40);
  xid := 'AG-'||left(coalesce(ch->>'id','x'),12)||'-'||regexp_replace(ext,'[^A-Za-z0-9_-]','','g');
  if exists(select 1 from erp_docs where company_id=cid and collection='tableorder' and id=xid) then return json_build_object('ok',true,'dup',true,'no',xid); end if;
  mk := coalesce(nullif(ch->>'markup','')::numeric,0); incl := coalesce(ch->>'incl','true')<>'false';
  tax := coalesce((select (data->>'v')::numeric from erp_docs where company_id=cid and collection='kv' and id='tax'),0);
  for it in select * from jsonb_array_elements(_o->'items') loop
    select d.id, d.data into p from erp_docs d where d.company_id=cid and d.collection='product' and coalesce(d.data->>'active','true')<>'false' and (
      d.id=coalesce(it->>'id','~') or (coalesce(it->>'code','')<>'' and d.data->'aggCodes'->>(ch->>'id') = it->>'code') or (coalesce(it->>'sku','')<>'' and d.data->>'sku'=it->>'sku') or lower(btrim(d.data->>'name'))=lower(btrim(coalesce(it->>'name','~'))) or lower(btrim(d.data->>'nameEn'))=lower(btrim(coalesce(it->>'name','~'))))
      order by (d.id=coalesce(it->>'id','~')) desc, (d.data->'aggCodes'->>(ch->>'id') = it->>'code') desc nulls last limit 1;
    q := least(greatest(coalesce(nullif(it->>'qty','')::numeric,1),1),99);
    nm := coalesce(p.data->>'name', it->>'name', it->>'code', '?');
    pr := coalesce(nullif(it->>'price','')::numeric, round(coalesce(nullif(p.data->>'price','')::numeric,0)*(1+mk/100)*(case when incl then 1+tax/100 else 1 end),2));
    items := items || jsonb_build_array(jsonb_build_object('productId',coalesce(p.id,''),'name',nm,'qty',q,'price',pr,'note',left(coalesce(it->>'note',''),120),'unmatched',p.id is null));
    sub := sub + q*pr;
    if jsonb_typeof(it->'options')='array' then
      for op in select * from jsonb_array_elements(it->'options') loop
        items := items || jsonb_build_array(jsonb_build_object('productId','','name','↳ '||left(coalesce(op->>'name',''),60),'qty',q*coalesce(nullif(op->>'qty','')::numeric,1),'price',coalesce(nullif(op->>'price','')::numeric,0),'note','↳ '||nm,'opt',true));
        sub := sub + q*coalesce(nullif(op->>'qty','')::numeric,1)*coalesce(nullif(op->>'price','')::numeric,0);
      end loop;
    end if;
  end loop;
  perform erp_site_put(cid,'tableorder',xid,jsonb_build_object('no',xid,'table',left(coalesce(ch->>'name','منصة')||' '||ext,20),'items',items,'sub',round(sub,2),'vat',0,
    'total',round(coalesce(nullif(_o->>'total','')::numeric,sub),2),'note',left(coalesce(_o->>'note',''),300),'name',left(coalesce(_o->>'customer',''),60),'status',case when coalesce(ch->>'auto','')='true' then 'prep' else 'new' end,
    'tok',md5(random()::text||xid),'at',nowms,'log',jsonb_build_array(jsonb_build_object('s','new','at',nowms,'by','🛵 '||coalesce(ch->>'name',''))),
    'agg',jsonb_build_object('ch',ch->>'id','chName',ch->>'name','ext',ext,'phone',left(coalesce(_o->>'phone',''),20),'type',left(coalesce(_o->>'type','delivery'),12),'payment',left(coalesce(_o->>'payment','prepaid'),12),'incl',incl,'src','webhook')));
  return json_build_object('ok',true,'no',xid,'items',jsonb_array_length(items),'total',round(coalesce(nullif(_o->>'total','')::numeric,sub),2));
end $$;
grant execute on function erp_agg_in(text,jsonb) to anon, authenticated;

-- ===== HG: targeted export of chosen collections (super admin: bulk download of attachments and product images). Safe to re-run =====
create or replace function erp_srv_export_coll(_secret text,_company uuid,_colls text[],_offset int default 0,_limit int default 200)
returns json language plpgsql security definer stable as $$
begin
  perform erp_srv_ok(_secret);
  return coalesce((select json_agg(json_build_object('c',collection,'i',id,'d',data))
    from (select collection,id,data from erp_docs where company_id=_company and collection = any(_colls)
          order by collection,id offset coalesce(_offset,0) limit least(coalesce(_limit,200),500)) t),'[]'::json);
end $$;
grant execute on function erp_srv_export_coll(text,uuid,text[],int,int) to anon, authenticated;

-- ===== HJ: split bill & tips from the QR table (partial online payments) + customer feedback links. Safe to re-run =====
create or replace function erp_menu_paypart(_company uuid,_no text,_tok text,_pid text,_amt numeric,_tip numeric default 0,_st text default '') returns json language plpgsql security definer as $$
declare o jsonb; parts jsonb; nowms numeric := floor(extract(epoch from now())*1000);
begin
  select data into o from erp_docs where company_id=_company and collection='tableorder' and id=_no;
  if o is null or coalesce(o->>'tok','')<>coalesce(_tok,'') then raise exception 'NOT_FOUND'; end if;
  if coalesce(o->>'status','') in ('paid','cancelled') then return json_build_object('ok',true,'status',o->>'status'); end if;
  if coalesce(_pid,'')='' or coalesce(_amt,0)<=0 or _amt>100000 or coalesce(_tip,0)<0 or coalesce(_tip,0)>10000 then raise exception 'BAD_PAY'; end if;
  parts := coalesce(o->'payParts','[]'::jsonb);
  if exists(select 1 from jsonb_array_elements(parts) x where x->>'pid'=_pid) then return json_build_object('ok',true,'dup',true); end if;
  if jsonb_array_length(parts)>=20 then raise exception 'TOO_MANY'; end if;
  parts := parts || jsonb_build_array(jsonb_build_object('pid',left(_pid,80),'amt',round(_amt,2),'tip',round(coalesce(_tip,0),2),'st',left(coalesce(_st,''),20),'at',nowms));
  perform erp_site_put(_company,'tableorder',_no,o || jsonb_build_object('payParts',parts,'payNoteAt',nowms));
  perform erp_site_put(_company,'tablecall','TC-'||nowms::bigint||'-q',jsonb_build_object('table',o->>'table','kind','pay','no',_no,'at',nowms,'status','new'));
  return json_build_object('ok',true,'parts',jsonb_array_length(parts));
end $$;
grant execute on function erp_menu_paypart(uuid,text,text,text,numeric,numeric,text) to anon, authenticated;

create or replace function erp_menu_order_status(_company uuid,_no text,_tok text) returns json language plpgsql security definer stable as $$
declare d jsonb;
begin
  select data into d from erp_docs where company_id=_company and collection='tableorder' and id=_no;
  if d is null or coalesce(d->>'tok','')<>coalesce(_tok,'') then return json_build_object('ok',false); end if;
  return json_build_object('ok',true,'no',d->>'no','table',d->>'table','status',d->>'status','total',d->'total','sub',d->'sub','vat',d->'vat','items',d->'items','log',d->'log','paid',coalesce(d->>'paid','false'),
    'payParts',coalesce(d->'payParts','[]'::jsonb),'fb',exists(select 1 from erp_docs where company_id=_company and collection='feedback' and id='FB-'||_no));
end $$;
grant execute on function erp_menu_order_status(uuid,text,text) to anon, authenticated;

-- feedback: a request («fbreq», created by staff with a random token) or a QR table order (its own token)
create or replace function erp_fb_get(_company uuid,_id text,_tok text) returns json language plpgsql security definer stable as $$
declare r jsonb; nm text;
begin
  select data->'v'->>'title' into nm from erp_docs where company_id=_company and collection='kv' and id='menucfg';
  if _id like 'TO-%' then select data into r from erp_docs where company_id=_company and collection='tableorder' and id=_id;
  else select data into r from erp_docs where company_id=_company and collection='fbreq' and id=_id; end if;
  if r is null or coalesce(r->>'tok','')<>coalesce(_tok,'') or length(coalesce(_tok,''))<8 then return json_build_object('ok',false); end if;
  return json_build_object('ok',true,'no',coalesce(r->>'no',_id),'name',coalesce(r->>'name',''),'title',coalesce(nm,''),'done',exists(select 1 from erp_docs where company_id=_company and collection='feedback' and id='FB-'||_id));
end $$;
grant execute on function erp_fb_get(uuid,text,text) to anon, authenticated;

create or replace function erp_fb_submit(_company uuid,_id text,_tok text,_rating int,_comment text default '',_tags jsonb default '[]'::jsonb,_name text default '') returns json language plpgsql security definer as $$
declare r jsonb; ch text; nowms numeric := floor(extract(epoch from now())*1000);
begin
  if _id like 'TO-%' then select data into r from erp_docs where company_id=_company and collection='tableorder' and id=_id; ch := 'qr';
  else select data into r from erp_docs where company_id=_company and collection='fbreq' and id=_id; ch := coalesce(r->>'ch','web'); end if;
  if r is null or coalesce(r->>'tok','')<>coalesce(_tok,'') or length(coalesce(_tok,''))<8 then raise exception 'NOT_FOUND'; end if;
  if exists(select 1 from erp_docs where company_id=_company and collection='feedback' and id='FB-'||_id) then return json_build_object('ok',true,'dup',true); end if;
  if _rating is null or _rating<1 or _rating>5 then raise exception 'BAD_RATING'; end if;
  if jsonb_typeof(coalesce(_tags,'[]'::jsonb))<>'array' then _tags := '[]'::jsonb; end if;
  perform erp_site_put(_company,'feedback','FB-'||_id,jsonb_build_object('ref',_id,'no',coalesce(r->>'no',_id),'ch',ch,'rating',_rating,'comment',left(coalesce(_comment,''),600),'tags',_tags,
     'name',left(coalesce(nullif(_name,''),r->>'name',''),60),'mobile',coalesce(r->>'mobile',''),'table',coalesce(r->>'table',''),'party',coalesce(r->>'party',''),'at',nowms,'status',case when _rating<=2 then 'open' else 'ok' end));
  if _rating<=2 then perform erp_site_put(_company,'tablecall','TC-'||nowms::bigint||'-f',jsonb_build_object('table',coalesce(r->>'table',''),'kind','complaint','no',_id,'at',nowms,'status','new','rating',_rating)); end if;
  return json_build_object('ok',true);
end $$;
grant execute on function erp_fb_submit(uuid,text,text,int,text,jsonb,text) to anon, authenticated;

-- ===== HX: ⏰ time-of-day pricing on every ordering channel + ⭐ one loyalty program across the website, QR menu, kiosk and cashier
-- Run once on each server (main + company servers). Safe to re-run: existing functions are patched in place only when not yet patched.
-- Reads company settings: kv 'timeprice' (rules), kv 'posx'.v.loy (loyalty), kv 'soldout' (items sold out today).

-- helpers ------------------------------------------------------------------------------------------------------------
create or replace function erp_hx_n(_t text) returns numeric language plpgsql immutable as $$
begin return coalesce(nullif(btrim(coalesce(_t,'')),'')::numeric,0); exception when others then return 0; end $$;
create or replace function erp_hx_min(_t text,_d int) returns int language plpgsql immutable as $$
declare a text[];
begin
  if coalesce(_t,'')='' then return _d; end if;
  a := string_to_array(_t,':');
  return least(1439,greatest(0,(a[1])::int*60+coalesce(nullif(a[2],'')::int,0)));
exception when others then return _d; end $$;
create or replace function erp_hx_mob(_t text) returns text language sql immutable as $$ select right(regexp_replace(coalesce(_t,''),'\D','','g'),9) $$;

-- ⏰ time pricing ------------------------------------------------------------------------------------------------------
-- the highest discount % of the rules active now for a channel (pos | web | qr | kiosk) and an item
create or replace function erp_tp_pct(_company uuid,_ch text,_pid text,_cat text) returns numeric language plpgsql stable security definer as $$
declare c jsonb; r jsonb; t timestamp; dw int; mm int; a int; b int; best numeric := 0; d text;
begin
  select data->'v' into c from erp_docs where company_id=_company and collection='kv' and id='timeprice';
  if c is null or coalesce(c->>'on','')<>'true' then return 0; end if;
  begin t := now() at time zone coalesce(nullif(c->>'tz',''),'Asia/Riyadh'); exception when others then t := now() at time zone 'Asia/Riyadh'; end;
  dw := extract(dow from t)::int; mm := extract(hour from t)::int*60+extract(minute from t)::int; d := to_char(t,'YYYY-MM-DD');
  for r in select * from jsonb_array_elements(case when jsonb_typeof(c->'rules')='array' then c->'rules' else '[]'::jsonb end) loop
    if coalesce(r->>'on','true')='false' then continue; end if;
    if jsonb_typeof(r->'ch')='array' and jsonb_array_length(r->'ch')>0 and not ((r->'ch') ? _ch) then continue; end if;
    if jsonb_typeof(r->'days')='array' and jsonb_array_length(r->'days')>0 and not ((r->'days') @> to_jsonb(dw)) then continue; end if;
    if coalesce(r->>'d1','')<>'' and d < r->>'d1' then continue; end if;
    if coalesce(r->>'d2','')<>'' and d > r->>'d2' then continue; end if;
    a := erp_hx_min(r->>'from',0); b := erp_hx_min(r->>'to',1439);
    if a<=b then if mm<a or mm>b then continue; end if; else if mm<a and mm>b then continue; end if; end if;
    if r->>'scope'='cats' and not (coalesce(r->'cats','[]'::jsonb) ? coalesce(_cat,'')) then continue; end if;
    if r->>'scope'='items' and not (coalesce(r->'items','[]'::jsonb) ? coalesce(_pid,'')) then continue; end if;
    best := greatest(best,least(90,greatest(0,erp_hx_n(r->>'pct'))));
  end loop;
  return best;
end $$;
revoke execute on function erp_tp_pct(uuid,text,text,text) from public, anon, authenticated;
create or replace function erp_tp_apply(_company uuid,_ch text,_pid text,_cat text,_price numeric) returns numeric language plpgsql stable security definer as $$
declare p numeric := erp_tp_pct(_company,_ch,_pid,_cat);
begin if p<=0 or coalesce(_price,0)<=0 then return _price; end if; return round(_price*(1-p/100),2); end $$;
revoke execute on function erp_tp_apply(uuid,text,text,text,numeric) from public, anon, authenticated;
-- website: an item already on offer keeps its offer price unless the owner allows combining
create or replace function erp_tp_price(_company uuid,_pid text,_cat text,_price numeric,_old numeric,_offer text) returns numeric language plpgsql stable security definer as $$
declare c jsonb;
begin
  select data->'v' into c from erp_docs where company_id=_company and collection='kv' and id='timeprice';
  if c is null or coalesce(c->>'on','')<>'true' then return _price; end if;
  if coalesce(c->>'stack','')<>'true' and ((coalesce(_old,0)>coalesce(_price,0)) or coalesce(_offer,'')<>'') then return _price; end if;
  return erp_tp_apply(_company,'web',_pid,_cat,_price);
end $$;
revoke execute on function erp_tp_price(uuid,text,text,numeric,numeric,text) from public, anon, authenticated;
create or replace function erp_tp_public(_company uuid) returns jsonb language sql stable security definer as $$
  select case when c is null or coalesce(c->>'on','')<>'true' then jsonb_build_object('on',false) else
    jsonb_build_object('on',true,'tz',coalesce(nullif(c->>'tz',''),'Asia/Riyadh'),'stack',coalesce(c->>'stack','')='true',
      'rules',coalesce((select jsonb_agg(jsonb_build_object('name',left(coalesce(r->>'name',''),40),'days',r->'days','from',r->>'from','to',r->>'to','d1',r->>'d1','d2',r->>'d2','pct',erp_hx_n(r->>'pct'),'scope',coalesce(r->>'scope','all'),'cats',r->'cats','items',r->'items','ch',r->'ch'))
        from jsonb_array_elements(case when jsonb_typeof(c->'rules')='array' then c->'rules' else '[]'::jsonb end) r where coalesce(r->>'on','true')<>'false'),'[]'::jsonb)) end
  from (select (select data->'v' from erp_docs where company_id=_company and collection='kv' and id='timeprice') c) x $$;
revoke execute on function erp_tp_public(uuid) from public, anon, authenticated;

-- 🚫 sold out today -----------------------------------------------------------------------------------------------------
create or replace function erp_so_list(_company uuid) returns jsonb language sql stable security definer as $$
  select coalesce((select jsonb_agg(k) from jsonb_each(coalesce((select data->'v' from erp_docs where company_id=_company and collection='kv' and id='soldout'),'{}'::jsonb)) e(k,v)
    where jsonb_typeof(v)='object' and (v->'until' is null or jsonb_typeof(v->'until')='null' or erp_hx_n(v->>'until') >= floor(extract(epoch from now())/86400))),'[]'::jsonb) $$;
revoke execute on function erp_so_list(uuid) from public, anon, authenticated;

-- ⭐ loyalty --------------------------------------------------------------------------------------------------------------
create or replace function erp_loy_cfg(_company uuid) returns jsonb language sql stable security definer as $$
  select coalesce((select data->'v'->'loy' from erp_docs where company_id=_company and collection='kv' and id='posx'),'{}'::jsonb) $$;
revoke execute on function erp_loy_cfg(uuid) from public, anon, authenticated;
-- balance of a customer by mobile (all their customer cards): POS, invoiced website orders, returns, gifts; minus points held by open website orders
create or replace function erp_loy_bal(_company uuid,_mob text) returns jsonb language plpgsql stable security definer as $$
declare L jsonb := erp_loy_cfg(_company); mob text := erp_hx_mob(_mob); ids text[]; bal numeric := 0; adj numeric := 0; hold numeric := 0; spend numeric := 0; last numeric := 0; lastAdj numeric := 0;
  per numeric; pts numeric; mi numeric; td numeric := floor(extract(epoch from now())/86400); tier jsonb; t jsonb; mult numeric := 1; tn text := '';
begin
  if coalesce(L->>'on','')<>'true' or length(mob)<8 then return jsonb_build_object('on',coalesce(L->>'on','')='true','bal',0); end if;
  per := greatest(0.01,coalesce(nullif(erp_hx_n(L->>'per'),0),10)); pts := coalesce(nullif(erp_hx_n(L->>'pts'),0),1); mi := erp_hx_n(L->>'minInv');
  select array_agg(id) into ids from erp_docs where company_id=_company and collection='party' and coalesce(data->>'type','')<>'SUPPLIER'
    and (erp_hx_mob(data->>'mobile')=mob or erp_hx_mob(data->>'phone')=mob);
  if ids is not null then
    select coalesce(sum(case
        when data->>'type'='POS' then erp_hx_n(data->>'loyEarn')-erp_hx_n(data->>'loyUsed')
        when data->>'type'='POSRETURN' then -(case when abs(erp_hx_n(data->>'total'))<mi then 0 when coalesce(L->>'mode','')='invoice' then pts else floor(abs(erp_hx_n(data->>'total'))/per)*pts end)
        when data->>'type'='SALE' and data->>'status'='confirmed' then erp_hx_n(data->>'loyEarn')-erp_hx_n(data->>'loyUsed')
        when data->>'type'='SRETURN' and data->>'status'='confirmed' then -erp_hx_n(data->>'loyEarnRev') else 0 end),0),
      coalesce(sum(case when data->>'type' in ('POS','SALE') and erp_hx_n(data->>'date')>=td-365 then erp_hx_n(data->>'total')
        when data->>'type' in ('POSRETURN','SRETURN') and erp_hx_n(data->>'date')>=td-365 then -abs(erp_hx_n(data->>'total')) else 0 end),0),
      coalesce(max(case when data->>'type' in ('POS','SALE') then erp_hx_n(data->>'date') end),0)
      into bal, spend, last
      from erp_docs where company_id=_company and collection='invoice' and data->>'party' = any(ids) and coalesce(data->>'status','')<>'void';
    select coalesce(sum(erp_hx_n(data->>'pts')),0), coalesce(max(floor(erp_hx_n(data->>'at')/86400000)),0) into adj, lastAdj
      from erp_docs where company_id=_company and collection='loyadj' and data->>'party' = any(ids);
  end if;
  select coalesce(sum(erp_hx_n(data->>'loyUsed')),0) into hold from erp_docs where company_id=_company and collection='weborder'
    and erp_hx_mob(data->>'mobile')=mob and erp_hx_n(data->>'loyUsed')>0 and coalesce(data->>'invId','')='' and coalesce(data->>'status','') not in ('cancelled');
  bal := floor(bal+adj-hold);
  if erp_hx_n(L->>'expDays')>0 and greatest(last,lastAdj)>0 and td-greatest(last,lastAdj) > erp_hx_n(L->>'expDays') then bal := 0; end if;
  if jsonb_typeof(L->'tiers')='array' then
    for t in select * from jsonb_array_elements(L->'tiers') loop
      if coalesce(t->>'n','')<>'' and spend >= erp_hx_n(t->>'min') and (tier is null or erp_hx_n(t->>'min') >= erp_hx_n(tier->>'min')) then tier := t; end if;
    end loop;
    if tier is not null then tn := tier->>'n'; mult := greatest(1,coalesce(nullif(erp_hx_n(tier->>'mult'),0),1)); end if;
  end if;
  return jsonb_build_object('on',true,'bal',greatest(0,bal),'spend',round(spend,2),'tier',tn,'mult',mult,'val',erp_hx_n(L->>'val'),'minRedeem',erp_hx_n(L->>'minRedeem'),'maxPct',coalesce(nullif(erp_hx_n(L->>'maxPct'),0),100));
end $$;
revoke execute on function erp_loy_bal(uuid,text) from public, anon, authenticated;
create or replace function erp_loy_public(_company uuid) returns jsonb language sql stable security definer as $$
  select case when coalesce(L->>'on','')<>'true' then jsonb_build_object('on',false) else jsonb_build_object('on',true,'per',erp_hx_n(L->>'per'),'pts',erp_hx_n(L->>'pts'),'mode',coalesce(L->>'mode','amount'),'val',erp_hx_n(L->>'val'),
    'web',coalesce(L->'ch'->>'web','both'),'qr',coalesce(L->'ch'->>'qr','earn'),'kiosk',coalesce(L->'ch'->>'kiosk','earn'),
    'tiers',coalesce((select jsonb_agg(jsonb_build_object('n',t->>'n','min',erp_hx_n(t->>'min'),'mult',erp_hx_n(t->>'mult'))) from jsonb_array_elements(case when jsonb_typeof(L->'tiers')='array' then L->'tiers' else '[]'::jsonb end) t where coalesce(t->>'n','')<>''),'[]'::jsonb)) end
  from (select erp_loy_cfg(_company) L) x $$;
revoke execute on function erp_loy_public(uuid) from public, anon, authenticated;
-- points a website order may redeem (validated on the server, never trusted from the browser)
create or replace function erp_loy_redeem(_company uuid,_mob text,_base numeric,_o jsonb) returns jsonb language plpgsql stable security definer as $$
declare L jsonb := erp_loy_cfg(_company); b jsonb; bal numeric; v numeric; p numeric;
begin
  if coalesce(_o->>'loyUse','')<>'true' or coalesce(L->>'on','')<>'true' or coalesce(L->'ch'->>'web','both')<>'both' then return jsonb_build_object('p',0,'v',0); end if;
  v := erp_hx_n(L->>'val'); if v<=0 or coalesce(_base,0)<=0 then return jsonb_build_object('p',0,'v',0); end if;
  b := erp_loy_bal(_company,_mob); bal := erp_hx_n(b->>'bal');
  if bal < erp_hx_n(L->>'minRedeem') or bal<=0 then return jsonb_build_object('p',0,'v',0); end if;
  p := least(bal, floor((_base*least(100,coalesce(nullif(erp_hx_n(L->>'maxPct'),0),100))/100)/v));
  return jsonb_build_object('p',p,'v',round(p*v,2));
end $$;
revoke execute on function erp_loy_redeem(uuid,text,numeric,jsonb) from public, anon, authenticated;

-- public calls used by the website ----------------------------------------------------------------------------------------
create or replace function erp_site_tp(_company uuid) returns json language plpgsql stable security definer as $$
begin
  if erp_site_ok(_company,null) is null then return json_build_object('tp',jsonb_build_object('on',false)); end if;
  return json_build_object('tp',erp_tp_public(_company),'loy',erp_loy_public(_company));
end $$;
grant execute on function erp_site_tp(uuid) to anon, authenticated;
create or replace function erp_site_loy(_company uuid,_tok text) returns json language plpgsql stable security definer as $$
declare m text;
begin
  m := erp_site_auth(_company,_tok);
  return (erp_loy_bal(_company,m) || jsonb_build_object('web',coalesce(erp_loy_cfg(_company)->'ch'->>'web','both')))::json;
end $$;
grant execute on function erp_site_loy(uuid,text) to anon, authenticated;

-- QR menu order with the guest's mobile (earns points when the cashier collects it)
create or replace function erp_menu_order_m(_company uuid,_table text,_items jsonb,_note text,_name text,_mobile text) returns json language plpgsql security definer as $$
declare r json; mob text := left(regexp_replace(coalesce(_mobile,''),'[^0-9+]','','g'),16);
begin
  r := erp_menu_order(_company,_table,_items,_note,_name);
  if length(regexp_replace(mob,'\D','','g'))>=8 then
    update erp_docs set data=data||jsonb_build_object('mobile',mob), updated_at=now() where company_id=_company and collection='tableorder' and id=r->>'no';
  end if;
  return r;
end $$;
grant execute on function erp_menu_order_m(uuid,text,jsonb,text,text,text) to anon, authenticated;

-- in-place patches of the existing ordering functions -------------------------------------------------------------------
do $d$ declare f text; g text; st text := ''; begin
  -- website prices: time discount (server-side, matches what the shop shows)
  select pg_get_functiondef(p.oid) into f from pg_proc p where proname='erp_site_price' and pronargs=4 limit 1;
  if f is not null and position('erp_tp_price' in f)=0 then
    g := replace(f,'''price'',r.price,','''price'',erp_tp_price(_company,r.id,r.d->>''category'',r.price,r.oldp,r.offer),''lp'',r.price,');
    g := replace(g,'sub := sub + r.price*q;','sub := sub + erp_tp_price(_company,r.id,r.d->>''category'',r.price,r.oldp,r.offer)*q;');
    if g<>f and position('sub := sub + erp_tp_price' in g)>0 then execute g; st := st||' site_price'; end if;
  elsif f is not null then st := st||' site_price(already)'; end if;
  -- website order: redeem loyalty points
  select pg_get_functiondef(p.oid) into f from pg_proc p where proname='erp_site_order' and pronargs=3 limit 1;
  if f is not null and position('erp_loy_redeem' in f)=0 then
    g := regexp_replace(f,'declare\s+w jsonb;','declare lyr jsonb; w jsonb;');
    g := replace(g,'fee := (sh->>''fee'')::numeric;','fee := (sh->>''fee'')::numeric; lyr := erp_loy_redeem(_company,m,sub-disc,_o); disc := disc + erp_hx_n(lyr->>''v'');');
    g := replace(g,'''firstDisc'',fd,','''firstDisc'',fd,''loyUsed'',erp_hx_n(lyr->>''p''),''loyValue'',erp_hx_n(lyr->>''v''),');
    if position('lyr := erp_loy_redeem' in g)>0 and position('declare lyr jsonb' in g)>0 then execute g; st := st||' site_order'; end if;
  elsif f is not null then st := st||' site_order(already)'; end if;
  -- QR table order: time discount + sold-out items refused
  select pg_get_functiondef(p.oid) into f from pg_proc p where proname='erp_menu_order' and pronargs=5 limit 1;
  if f is not null and position('erp_tp_apply' in f)=0 then
    g := replace(f,'pr := coalesce(nullif(p->>''price'','''')::numeric,0);',
      'if erp_so_list(_company) ? (it->>''id'') then raise exception ''SOLD_OUT:%'',p->>''name''; end if; pr := erp_tp_apply(_company,''qr'',it->>''id'',p->>''category'',coalesce(nullif(p->>''price'','''')::numeric,0));');
    if g<>f then execute g; st := st||' menu_order'; end if;
  elsif f is not null then st := st||' menu_order(already)'; end if;
  -- QR menu: publish time pricing, sold-out list and loyalty info
  select pg_get_functiondef(p.oid) into f from pg_proc p where proname='erp_menu_get' and pronargs=1 limit 1;
  if f is not null and position('erp_tp_public' in f)=0 then
    g := replace(f,'json_build_object(''ok'',true,''cfg'',m,','json_build_object(''ok'',true,''tp'',erp_tp_public(_company),''soldout'',erp_so_list(_company),''loy'',erp_loy_public(_company),''cfg'',m,');
    if g<>f then execute g; st := st||' menu_get'; end if;
  elsif f is not null then st := st||' menu_get(already)'; end if;
  raise notice 'HX patched:%', st;
  perform set_config('erp.hx',st,false);
end $d$;
select 'hx_ok'||coalesce(' —'||nullif(current_setting('erp.hx',true),''),'') as status;

-- ===== HZ: 🚶 guests join the restaurant's door waitlist themselves by scanning a QR code, and follow their place live. Safe to re-run =====
-- Uses kv 'rwaitcfg' ({qr:true, avg:<minutes>, tables:<count>}) kept by the app; records go to the 'rwait' collection used by the app's waitlist.
create or replace function erp_rwait_join(_company uuid,_name text,_mobile text,_guests int,_branch text default '') returns json language plpgsql security definer as $$
declare c jsonb; mob text := left(regexp_replace(coalesce(_mobile,''),'[^0-9+]','','g'),16); nowms numeric := floor(extract(epoch from now())*1000); rid text; tok text; n int; pos int;
begin
  select data->'v' into c from erp_docs where company_id=_company and collection='kv' and id='rwaitcfg';
  if c is null or coalesce(c->>'qr','')<>'true' then raise exception 'WAIT_OFF'; end if;
  if length(regexp_replace(mob,'\D','','g'))<8 then raise exception 'BAD_MOBILE'; end if;
  select count(*) into n from erp_docs where company_id=_company and collection='rwait' and right(regexp_replace(coalesce(data->>'mobile',''),'\D','','g'),9)=right(regexp_replace(mob,'\D','','g'),9) and coalesce((data->>'at')::numeric,0)>nowms-3600000;
  if n>=3 then raise exception 'TOO_MANY'; end if;
  select count(*) into n from erp_docs where company_id=_company and collection='rwait' and data->>'status' in ('wait','notified') and coalesce((data->>'at')::numeric,0)>nowms-43200000;
  if n>=80 then raise exception 'FULL'; end if;
  rid := 'RW-'||nowms::bigint||'-'||substr(md5(random()::text),1,4); tok := md5(random()::text||clock_timestamp()::text||rid);
  perform erp_site_put(_company,'rwait',rid,jsonb_build_object('name',left(coalesce(nullif(btrim(_name),''),'ضيف'),60),'mobile',mob,'guests',least(greatest(coalesce(_guests,2),1),40),
    'status','wait','at',nowms,'branchId',left(coalesce(_branch,''),40),'src','qr','tok',tok,'by','📱 QR'));
  select count(*) into pos from erp_docs where company_id=_company and collection='rwait' and data->>'status' in ('wait','notified') and coalesce((data->>'at')::numeric,0)>nowms-43200000
    and coalesce(data->>'branchId','')=coalesce(_branch,'') and coalesce((data->>'at')::numeric,0)<=nowms;
  return json_build_object('id',rid,'tok',tok,'pos',pos,'eta',ceil(greatest(0,pos-coalesce(nullif(c->>'free','')::numeric,0))*coalesce(nullif(c->>'avg','')::numeric,45)/greatest(1,coalesce(nullif(c->>'tables','')::numeric,10))/5)*5);
end $$;
grant execute on function erp_rwait_join(uuid,text,text,int,text) to anon, authenticated;
create or replace function erp_rwait_pos(_company uuid,_id text,_tok text) returns json language plpgsql stable security definer as $$
declare d jsonb; c jsonb; pos int;
begin
  select data into d from erp_docs where company_id=_company and collection='rwait' and id=_id;
  if d is null or coalesce(d->>'tok','')<>coalesce(_tok,'') then return json_build_object('ok',false); end if;
  select data->'v' into c from erp_docs where company_id=_company and collection='kv' and id='rwaitcfg';
  select count(*) into pos from erp_docs where company_id=_company and collection='rwait' and data->>'status' in ('wait','notified')
    and coalesce(data->>'branchId','')=coalesce(d->>'branchId','') and coalesce((data->>'at')::numeric,0)<=coalesce((d->>'at')::numeric,0) and coalesce((data->>'at')::numeric,0)>coalesce((d->>'at')::numeric,0)-43200000;
  return json_build_object('ok',true,'status',d->>'status','name',d->>'name','guests',d->'guests','table',d->>'table','pos',case when d->>'status' in ('wait','notified') then pos else 0 end,
    'eta',ceil(greatest(0,pos-coalesce(nullif(c->>'free','')::numeric,0))*coalesce(nullif(c->>'avg','')::numeric,45)/greatest(1,coalesce(nullif(c->>'tables','')::numeric,10))/5)*5);
end $$;
grant execute on function erp_rwait_pos(uuid,text,text) to anon, authenticated;
create or replace function erp_rwait_leave(_company uuid,_id text,_tok text) returns json language plpgsql security definer as $$
declare d jsonb;
begin
  select data into d from erp_docs where company_id=_company and collection='rwait' and id=_id;
  if d is null or coalesce(d->>'tok','')<>coalesce(_tok,'') then return json_build_object('ok',false); end if;
  if d->>'status' in ('wait','notified') then perform erp_site_put(_company,'rwait',_id,d||jsonb_build_object('status','left','doneAt',floor(extract(epoch from now())*1000),'leftBy','guest')); end if;
  return json_build_object('ok',true);
end $$;
grant execute on function erp_rwait_leave(uuid,text,text) to anon, authenticated;
select 'hz_ok' as status;

-- ===== IH: 🌍 multi-country website — a visitor from Egypt (or any country added under «countries & currencies») sees and pays
-- local prices in the local currency with the local VAT; the head office stays in the base currency.
-- Reads kv 'countries' (list of {code,cur,sym,fx,pf,rnd,tax,base}); a product may carry its own local price in d.cprice.<code>.
create or replace function erp_cc_row(_company uuid,_cc text) returns jsonb language sql stable security definer as $$
  select e from erp_docs d, jsonb_array_elements(case when jsonb_typeof(d.data->'v')='array' then d.data->'v' else '[]'::jsonb end) e
  where d.company_id=_company and d.collection='kv' and d.id='countries' and coalesce(_cc,'')<>'' and e->>'code'=_cc and coalesce(e->>'base','')<>'true' limit 1
$$;
revoke execute on function erp_cc_row(uuid,text) from public, anon, authenticated;
create or replace function erp_cc_conv(_company uuid,_price numeric,_d jsonb default null) returns numeric language plpgsql stable security definer as $$
declare cc text := nullif(current_setting('erp.cc',true),''); c jsonb; fx numeric; pf numeric; rn numeric; own numeric;
begin
  if cc is null or _price is null then return _price; end if;
  c := erp_cc_row(_company,cc); if c is null then return _price; end if;
  begin own := nullif((_d->'cprice'->>cc)::numeric,0); exception when others then own := null; end;
  if own is not null then return own; end if;
  fx := coalesce(nullif((c->>'fx')::numeric,0),1); pf := coalesce(nullif((c->>'pf')::numeric,0),1); rn := coalesce(nullif((c->>'rnd')::numeric,0),0.01);
  return round(round(_price/fx*pf/rn)*rn,2);
end $$;
revoke execute on function erp_cc_conv(uuid,numeric,jsonb) from public, anon, authenticated;
create or replace function erp_cc_tax(_company uuid,_tax numeric) returns numeric language sql stable security definer as $$
  select coalesce((select (erp_cc_row(_company,nullif(current_setting('erp.cc',true),''))->>'tax')::numeric),_tax)
$$;
revoke execute on function erp_cc_tax(uuid,numeric) from public, anon, authenticated;
-- public country list for the website switch (no secrets: codes, names, currency, rate, VAT)
create or replace function erp_site_tp(_company uuid) returns json language plpgsql stable security definer as $$
declare L jsonb;
begin
  if erp_site_ok(_company,null) is null then return json_build_object('tp',jsonb_build_object('on',false)); end if;
  select case when jsonb_typeof(data->'v')='array' and jsonb_array_length(data->'v')>1 then (select jsonb_agg(jsonb_build_object('code',e->>'code','name',e->>'name','flag',e->>'flag','cur',e->>'cur','sym',e->>'sym','fx',e->'fx','pf',e->'pf','rnd',e->'rnd','tax',e->'tax','base',coalesce(e->>'base','')='true')) from jsonb_array_elements(data->'v') e) end
    into L from erp_docs where company_id=_company and collection='kv' and id='countries';
  return json_build_object('tp',erp_tp_public(_company),'loy',erp_loy_public(_company),'cc',L);
end $$;
grant execute on function erp_site_tp(uuid) to anon, authenticated;
-- patch pricing and ordering in place (idempotent)
do $$
declare s text; f text;
begin
  s := pg_get_functiondef('erp_site_price(uuid,jsonb,text,jsonb)'::regprocedure);
  if position('erp_cc_conv' in s)=0 then
    f := 'erp_tp_price(_company,r.id,r.d->>''category'',r.price,r.oldp,r.offer)';
    if position(f in s)>0 then s := replace(s,f,'erp_cc_conv(_company,'||f||',r.d)');
    else s := replace(replace(s,'''price'',r.price,','''price'',erp_cc_conv(_company,r.price,r.d),'),'sub := sub + r.price*q;','sub := sub + erp_cc_conv(_company,r.price,r.d)*q;'); end if;
    execute s;
  end if;
  s := pg_get_functiondef('erp_site_order(uuid,text,jsonb)'::regprocedure);
  if position('erp.cc' in s)=0 then
    s := regexp_replace(s,'\mbegin\M',E'begin\n  perform set_config(''erp.cc'',coalesce(case when (_o->>''cc'') ~ ''^[A-Z]{2}$'' then _o->>''cc'' end,''''),true); -- IH',''); 
    s := replace(s,'fee := (sh->>''fee'')::numeric;','fee := erp_cc_conv(_company,(sh->>''fee'')::numeric);');
    s := regexp_replace(s,'(tax := coalesce\(\(select \(data->>''v''\)::numeric from erp_docs where company_id=_company and collection=''kv'' and id=''tax''\),0\));','\1; tax := erp_cc_tax(_company,tax);');
    s := replace(s,'''branch'',_o->>''branch'',','''branch'',_o->>''branch'',''cc'',nullif(current_setting(''erp.cc'',true),''''),''cur'',(erp_cc_row(_company,nullif(current_setting(''erp.cc'',true),''''))->>''cur''),');
    execute s;
  end if;
end $$;

-- ===== IL: 🔒 the company logo is changed only from the super-admin panel (erp_company_update2). Company owners/managers can no longer
-- set or clear it from the company's own settings — enforced on the server, not only hidden in the screen.
create or replace function erp_company_logo_set(_token text,_logo text)
returns json language plpgsql security definer as $$
begin
  perform erp_auth(_token);
  raise exception 'LOGO_SUPER_ONLY: تغيير الشعار من واجهة المشرف فقط';
end $$;
grant execute on function erp_company_logo_set(text,text) to anon, authenticated;

-- ===== IM: 👤 usernames are unique per company (not across the whole platform) — «sho3eb» can exist in company A and company B.
-- Logins with a company link match the user of that company only; failed-login lockouts are per company; super-admin names stay unique
-- among super admins; the legacy login without a company refuses an ambiguous name instead of guessing. Idempotent.
do $$
declare s text; o text;
  procedure_patch text[][] := array[
   ['erp_user_save(text,uuid,text,text,text,text,boolean)','exists(select 1 from erp_users where username=lower(trim(_username)))','exists(select 1 from erp_users where username=lower(trim(_username)) and company_id is not distinct from me.company_id and not coalesce(is_super,false) and id is distinct from _id)'],
   ['erp_company_create(text,text,text,text,text,text)','exists(select 1 from erp_users where username=lower(trim(_admin_username)))','exists(select 1 from erp_users where username=lower(trim(_admin_username)) and coalesce(is_super,false))'],
   ['erp_super_bootstrap(text,text)','exists(select 1 from erp_users where username=lower(trim(_username)))','exists(select 1 from erp_users where username=lower(trim(_username)) and coalesce(is_super,false))'],
   ['erp_super_user_save(text,uuid,text,text,text,boolean)','exists(select 1 from erp_users where username=un)','exists(select 1 from erp_users where username=un and coalesce(is_super,false))'],
   ['erp_srv_import(text,uuid,text,jsonb)','delete from erp_users where username=ur.username and id<>ur.id','delete from erp_users where username=ur.username and id<>ur.id and company_id is not distinct from ur.company_id'],
   ['erp_login2(text,text,uuid)','select * into u from erp_users where username=un and active=true;','select * into u from erp_users where username=un and active=true and company_id=_company and not coalesce(is_super,false);'],
   ['erp_login_otp(text,text,uuid,text)','select * into u from erp_users where username=un and active=true;','select * into u from erp_users where username=un and active=true and company_id=_company and not coalesce(is_super,false);'],
   ['erp_login(text,text)','select * into u from erp_users where username=un and active=true;','select * into u from erp_users where username=un and active=true and not coalesce(is_super,false) and (select count(*) from erp_users x where x.username=un and x.active and not coalesce(x.is_super,false))=1;']];
  i int;
begin
  for i in 1..array_length(procedure_patch,1) loop
    begin
      s := pg_get_functiondef(procedure_patch[i][1]::regprocedure);
      if position(procedure_patch[i][3] in s)>0 then continue; end if;
      if position(procedure_patch[i][2] in s)=0 then raise notice 'IM: pattern not found in %', procedure_patch[i][1]; continue; end if;
      execute replace(s,procedure_patch[i][2],procedure_patch[i][3]);
    exception when undefined_function then raise notice 'IM: % not on this server', procedure_patch[i][1];
    end;
  end loop;
  -- per-company lockout key for company logins
  foreach o in array array['erp_login2(text,text,uuid)','erp_login_otp(text,text,uuid,text)'] loop
    begin
      s := pg_get_functiondef(o::regprocedure);
      if position('lk text' in s)=0 then
        s := replace(s,'g text;','g text; lk text := lower(trim(coalesce(_username,'''')))||''@''||coalesce(_company::text,'''');');
        s := replace(s,'erp_login_guard(un)','erp_login_guard(lk)');
        s := replace(s,'erp_login_failed(un)','erp_login_failed(lk)');
        s := replace(s,'delete from erp_login_fails where username=un;','delete from erp_login_fails where username in (un,lk);');
        execute s;
      end if;
    exception when undefined_function then null;
    end;
  end loop;
  -- the constraint itself
  if exists(select 1 from pg_constraint where conrelid='erp_users'::regclass and conname='erp_users_username_key') then
    alter table erp_users drop constraint erp_users_username_key;
  end if;
  if not exists(select 1 from pg_indexes where tablename='erp_users' and indexname='erp_users_co_uname') then
    create unique index erp_users_co_uname on erp_users(coalesce(company_id,'00000000-0000-0000-0000-000000000000'::uuid),username);
  end if;
  if not exists(select 1 from pg_indexes where tablename='erp_users' and indexname='erp_users_uname_idx') then
    create index erp_users_uname_idx on erp_users(username);
  end if;
end $$;
-- ===== IT: 🏷️ public price lookup for commercial price-checker devices (web mode / JSON API). Read-only, works only when the company
-- enabled «public price lookup» in the price-checker screen settings (kv pccfg.public = true). Safe to re-run =====
create or replace function erp_price_lookup(_company uuid,_bc text default null,_br text default null) returns json
language plpgsql security definer stable as $$
declare cfg jsonb; p record; lst text; bc text; brd jsonb; img text; sh jsonb; offs json;
begin
  select data->'v' into cfg from erp_docs where company_id=_company and collection='kv' and id='pccfg';
  if cfg is null or coalesce(cfg->>'public','')<>'true' then return json_build_object('ok',false,'err','DISABLED'); end if;
  select data into brd from erp_docs where company_id=_company and collection='branch' and id=_br;
  select x->>'code' into lst from erp_docs d, jsonb_array_elements(case when jsonb_typeof(d.data->'v')='array' then d.data->'v' else '[]'::jsonb end) x
    where d.company_id=_company and d.collection='kv' and d.id='pricelists' and x->>'branchId'=_br limit 1;
  if coalesce(_bc,'')='' then
    return json_build_object('ok',true,'meta',json_build_object(
      'company',(select name from erp_companies where id=_company),'logo',(select logo from erp_companies where id=_company),
      'branch',brd->>'name','country',brd->>'country','list',lst,
      'cfg',cfg-'pin',
      'tax',(select data->'v' from erp_docs where company_id=_company and collection='kv' and id='tax'),
      'countries',(select data->'v' from erp_docs where company_id=_company and collection='kv' and id='countries'),
      'scale',(select data->'v' from erp_docs where company_id=_company and collection='kv' and id='scalecfg')));
  end if;
  bc := trim(_bc);
  select id,data into p from erp_docs where company_id=_company and collection='product' and coalesce(data->>'active','true')<>'false'
    and (data->>'sku'=bc or data->>'code'=bc or coalesce(data->'barcodes','[]'::jsonb) ? bc
         or (length(bc)<=6 and ltrim(bc,'0')<>'' and (data->>'plu'=bc or ltrim(coalesce(data->>'plu',''),'0')=ltrim(bc,'0') or ltrim(coalesce(data->>'sku',''),'0')=ltrim(bc,'0'))))
    order by (data->>'sku'=bc) desc limit 1;
  if p.id is null then return json_build_object('ok',true,'found',false); end if;
  select coalesce(i.data->>'img',p.data->>'img') into img from erp_docs i where i.company_id=_company and i.collection='pimg' and i.id=p.id;
  if coalesce(cfg->>'shelf','true')<>'false' then
    select x into sh from erp_docs d, jsonb_array_elements(case when jsonb_typeof(d.data->'v')='array' then d.data->'v' else '[]'::jsonb end) with ordinality t(x,n)
      where d.company_id=_company and d.collection='kv' and d.id='shelves' and trim(x->>'bc')=trim(coalesce(p.data->>'sku',p.data->>'code',''))
      order by (coalesce(x->>'wh','')=coalesce(_br,'')) desc, n desc limit 1;
  end if;
  select coalesce(json_agg(json_build_object('kind',o.data->>'kind','line',l)),'[]'::json) into offs
    from erp_docs o, jsonb_array_elements(coalesce(o.data->'lines','[]'::jsonb)) l
    where o.company_id=_company and o.collection='offer' and o.data->>'status'='confirmed' and coalesce(o.data->>'enabled','true')<>'false'
      and (l->>'productId'=p.id or l->>'getPid'=p.id)
      and (coalesce(o.data->>'from','')='' or left(o.data->>'from',10)<=to_char(now() at time zone 'Asia/Riyadh','YYYY-MM-DD'))
      and (coalesce(o.data->>'to','')='' or left(o.data->>'to',10)>=to_char(now() at time zone 'Asia/Riyadh','YYYY-MM-DD'))
      and (jsonb_array_length(coalesce(o.data->'lists','[]'::jsonb))=0 or (lst is not null and (o.data->'lists') ? lst));
  return json_build_object('ok',true,'found',true,'p',json_build_object('id',p.id,'name',p.data->>'name','nameEn',p.data->>'nameEn','brand',p.data->>'brand',
      'unit',p.data->>'unit','size',p.data->>'size','sku',p.data->>'sku','code',p.data->>'code','category',p.data->>'category','price',p.data->'price',
      'lp',case when lst is null then null else p.data->'lp'->lst end,'cprice',p.data->'cprice','taxable',p.data->'taxable','taxPct',p.data->'taxPct',
      'byWeight',p.data->'byWeight','plu',p.data->>'plu','img',img),
    'shelf',case when sh is null then null else concat_ws('-',nullif(sh->>'line',''),nullif(sh->>'stand',''),nullif(sh->>'shelf','')) end,
    'offers',offs);
end $$;
grant execute on function erp_price_lookup(uuid,text,text) to anon, authenticated;


-- ===== JA: WhatsApp outbox (site password reset by WhatsApp, order received) + device lock after wrong passwords =====
-- ===== JA: 💬 WhatsApp outbox on the company server + store password reset by WhatsApp + order received message
--       🔐 device lock after repeated wrong passwords (unlocked by the general manager). Safe to re-run =====
create table if not exists erp_wa_outbox(id bigserial primary key, company_id uuid not null, to_phone text not null, body text not null, kind text,
  created_at timestamptz not null default now(), taken_at timestamptz, sent_at timestamptz, tries int not null default 0, err text);
alter table erp_wa_outbox enable row level security;
revoke all on erp_wa_outbox from anon, authenticated;
create index if not exists erp_wa_outbox_pending on erp_wa_outbox(id) where sent_at is null;

-- international number for WhatsApp from a local mobile (Saudi 05…, UAE 05…, Egypt 01…) by the customer / company country
create or replace function erp_wa_intl(_m text,_cc text) returns text language sql immutable as $$
  select case
    when x like '00%' then substr(x,3)
    when (x like '9665%' or x like '9715%' or x like '201%') then x
    when x ~ '^05[0-9]{8}$' then (case when upper(coalesce(_cc,''))='AE' then '971' else '966' end)||substr(x,2)
    when x ~ '^5[0-9]{8}$' then (case when upper(coalesce(_cc,''))='AE' then '971' else '966' end)||x
    when x ~ '^01[0-9]{9}$' then '20'||substr(x,2)
    else x end
  from (select regexp_replace(coalesce(_m,''),'[^0-9]','','g') x) t $$;

create or replace function erp_co_basecc(_company uuid) returns text language sql stable security definer as $$
  select coalesce((select x->>'code' from erp_docs d, jsonb_array_elements(case when jsonb_typeof(d.data->'v')='array' then d.data->'v' else '[]'::jsonb end) x
    where d.company_id=_company and d.collection='kv' and d.id='countries' and (x->>'base')='true' limit 1),'SA') $$;

create or replace function erp_wa_queue(_company uuid,_to text,_body text,_kind text) returns void language sql security definer as $$
  insert into erp_wa_outbox(company_id,to_phone,body,kind) values(_company,_to,left(_body,4000),_kind) $$;
revoke execute on function erp_wa_queue(uuid,text,text,text) from public, anon, authenticated;

-- store customers: forgot password → complex one-time code (XXXX-XXXX, 15 min, 5 tries) sent by WhatsApp from the company number
create or replace function erp_site_forgot_wa(_company uuid,_mobile text) returns json language plpgsql security definer as $$
declare m text := erp_site_norm(_mobile); u jsonb; code text := ''; k text; n int; cn text; cfg jsonb; al text := 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'; b bytea; i int;
begin
  if erp_site_ok(_company,null) is null then raise exception 'SITE_CLOSED'; end if;
  cfg := coalesce((select data->'v' from erp_docs where company_id=_company and collection='kv' and id='pwreset'),'{}'::jsonb);
  if coalesce(cfg->>'siteWa','false')<>'true' then return json_build_object('error','FP_CH_OFF'); end if;
  k := 'sitefpwa:'||_company::text||':'||m;
  select count(*) into n from erp_login_fails where username=k and at > now()-interval '1 hour'; if n >= 3 then return json_build_object('error','FP_LIMIT'); end if;
  insert into erp_login_fails(username,ip) values(k,erp_req_ip());
  u := erp_site_doc(_company,'webcust',m);
  if u is null then return json_build_object('ok',true,'masked','••••••'||right(m,3)); end if; -- do not reveal whether the number is registered
  b := gen_random_bytes(8);
  for i in 0..7 loop code := code || substr(al, (get_byte(b,i) % length(al))+1, 1); if i=3 then code := code||'-'; end if; end loop;
  perform erp_site_put(_company,'webcust',m,u||jsonb_build_object('fpHash',crypt(code,gen_salt('bf')),'fpExp',extract(epoch from now()+interval '15 minutes')*1000,'fpTries',0));
  select name into cn from erp_companies where id=_company;
  perform erp_wa_queue(_company, erp_wa_intl(m, coalesce(u->>'cc', erp_co_basecc(_company))),
    '🔐 '||coalesce(cn,'')||E'\nرمز استعادة كلمة المرور: *'||code||E'*\nصالح 15 دقيقة ولمرة واحدة. لا تشاركه مع أي شخص — لن نطلبه منك أبدًا.', 'site_fp');
  return json_build_object('ok',true,'masked','••••••'||right(m,3));
end $$;
grant execute on function erp_site_forgot_wa(uuid,text) to anon, authenticated;

-- store: "order received" message to the customer right after ordering (once per order, only for orders placed in the last 15 minutes)
create or replace function erp_site_order_wa(_company uuid,_no text) returns json language plpgsql security definer as $$
declare o jsonb; cn text; cfg jsonb; cur text;
begin
  cfg := coalesce((select data->'v' from erp_docs where company_id=_company and collection='kv' and id='wanotify'),'{}'::jsonb);
  if coalesce(cfg->>'siteOrder','false')<>'true' then return json_build_object('ok',false,'err','OFF'); end if;
  select data into o from erp_docs where company_id=_company and collection='weborder' and id=_no;
  if o is null or coalesce(o->>'waSent','')<>'' or coalesce((o->>'at')::numeric,0) < extract(epoch from now()-interval '15 minutes')*1000 then return json_build_object('ok',false); end if;
  update erp_docs set data = data||jsonb_build_object('waSent',extract(epoch from now())*1000) where company_id=_company and collection='weborder' and id=_no;
  select name into cn from erp_companies where id=_company; cur := coalesce(o->>'cur','');
  perform erp_wa_queue(_company, erp_wa_intl(coalesce(o->>'mobile',o->>'cust',''), coalesce(o->>'cc', erp_co_basecc(_company))),
    coalesce(cn,'')||E'\nعميلنا العزيز '||coalesce(o->>'name','')||E'\n✅ تم استلام طلبكم رقم '||_no||E'\nالإجمالي: '||coalesce(o->>'total','')||' '||cur||E'\nسنبلغكم بكل تحديث على حالة الطلب. شكرًا لتسوقكم معنا', 'site_order');
  return json_build_object('ok',true);
end $$;
grant execute on function erp_site_order_wa(uuid,text) to anon, authenticated;

-- the WhatsApp gateway on this server takes queued messages with its own secret (written by the server runner)
create or replace function erp_wa_outbox_take(_secret text,_limit int default 10) returns json language plpgsql security definer as $$
declare r json;
begin
  if coalesce(_secret,'')='' or length(_secret)<16 or not exists(select 1 from erp_srv_cfg where k='wa_secret' and v=_secret) then raise exception 'BAD_SECRET'; end if;
  with x as (select id from erp_wa_outbox where sent_at is null and tries<3 and created_at>now()-interval '30 minutes' and (taken_at is null or taken_at<now()-interval '2 minutes')
             order by id limit greatest(1,least(coalesce(_limit,10),50)) for update skip locked),
       u as (update erp_wa_outbox o set taken_at=now(), tries=o.tries+1 from x where o.id=x.id returning o.id,o.company_id,o.to_phone,o.body)
  select coalesce(json_agg(json_build_object('id',u.id,'to_phone',u.to_phone,'body',u.body,'link',c.link)),'[]'::json) into r from u left join erp_companies c on c.id=u.company_id;
  return r;
end $$;
create or replace function erp_wa_outbox_done(_secret text,_id bigint,_ok boolean,_err text) returns json language plpgsql security definer as $$
begin
  if coalesce(_secret,'')='' or length(_secret)<16 or not exists(select 1 from erp_srv_cfg where k='wa_secret' and v=_secret) then raise exception 'BAD_SECRET'; end if;
  update erp_wa_outbox set sent_at=case when _ok then now() else null end, err=case when _ok then null else left(_err,300) end where id=_id;
  if random()<0.01 then delete from erp_wa_outbox where created_at<now()-interval '30 days'; end if;
  return json_build_object('ok',true);
end $$;
grant execute on function erp_wa_outbox_take(text,int) to anon, authenticated;
grant execute on function erp_wa_outbox_done(text,bigint,boolean,text) to anon, authenticated;

-- company: recent WhatsApp outbox (status only, no codes)
create or replace function erp_wa_outbox_list(_token text) returns json language plpgsql security definer stable as $$
declare me erp_users;
begin
  me := erp_auth(_token); if me.role not in ('owner','manager') then raise exception 'FORBIDDEN'; end if;
  return coalesce((select json_agg(json_build_object('id',id,'to',left(to_phone,4)||'••••'||right(to_phone,3),'kind',kind,'at',created_at,'sent',sent_at,'tries',tries,'err',err) order by id desc)
    from (select * from erp_wa_outbox where company_id=me.company_id order by id desc limit 50) t),'[]'::json);
end $$;
grant execute on function erp_wa_outbox_list(text) to anon, authenticated;

create or replace function erp_pwreset_opts(_company uuid) returns json language plpgsql security definer stable as $$
declare c jsonb := coalesce((select data->'v' from erp_docs where company_id=_company and collection='kv' and id='pwreset'),'{}'::jsonb);
begin
  return json_build_object('email',coalesce(c->>'email','true')<>'false','sms',coalesce(c->>'sms','false')='true','siteSms',coalesce(c->>'siteSms','false')='true','siteWa',coalesce(c->>'siteWa','false')='true');
end $$;

-- ===== 🔐 device lock: after N wrong passwords on a device, that device cannot sign in to the company until the general manager unlocks it
create table if not exists erp_dev_lock(company_id uuid not null, dev text not null, fails int not null default 0, locked boolean not null default false,
  locked_at timestamptz, last_at timestamptz, ua text, last_user text, ip text, unlocked_by text, unlocked_at timestamptz, primary key(company_id,dev));
alter table erp_dev_lock enable row level security;
revoke all on erp_dev_lock from anon, authenticated;
create or replace function erp_devlock_cfg(_company uuid) returns jsonb language sql stable security definer as $$
  select coalesce((select data->'v' from erp_docs where company_id=_company and collection='kv' and id='devlockcfg'),'{"on":true,"max":5}'::jsonb) $$;
create or replace function erp_dev_note(_company uuid,_dev text,_user text,_ua text,_ok boolean) returns int language plpgsql security definer as $$
declare cfg jsonb := erp_devlock_cfg(_company); mx int; f int;
begin
  if coalesce(cfg->>'on','false')<>'true' or coalesce(_dev,'')='' or length(_dev)<16 then return 0; end if;
  if _ok then update erp_dev_lock set fails=0 where company_id=_company and dev=_dev and not locked; return 0; end if;
  mx := greatest(1,coalesce((cfg->>'max')::int,5));
  insert into erp_dev_lock as d(company_id,dev,fails,last_at,ua,last_user,ip) values(_company,_dev,1,now(),left(_ua,200),left(lower(coalesce(_user,'')),80),erp_req_ip())
    on conflict(company_id,dev) do update set fails=d.fails+1,last_at=now(),ua=excluded.ua,last_user=excluded.last_user,ip=excluded.ip returning fails into f;
  if f >= mx then update erp_dev_lock set locked=true, locked_at=now() where company_id=_company and dev=_dev and not locked; return -1; end if;
  return mx-f;
end $$;
revoke execute on function erp_dev_note(uuid,text,text,text,boolean) from public, anon, authenticated;
create or replace function erp_dev_locked(_company uuid,_dev text) returns boolean language sql stable security definer as $$
  select coalesce(erp_devlock_cfg(_company)->>'on','false')='true' and exists(select 1 from erp_dev_lock where company_id=_company and dev=_dev and locked) $$;
create or replace function erp_login3(_username text,_password text,_company uuid,_dev text,_ua text) returns json language plpgsql security definer as $$
declare r json; e text; left_ int;
begin
  if erp_dev_locked(_company,_dev) then return json_build_object('error','DEVICE_LOCKED:'||left(coalesce(_dev,''),6)); end if;
  r := erp_login2(_username,_password,_company); e := coalesce(r->>'error','');
  if e like 'BAD_CREDENTIALS%' then left_ := erp_dev_note(_company,_dev,_username,_ua,false);
    if left_ = -1 then return json_build_object('error','DEVICE_LOCKED:'||left(coalesce(_dev,''),6)); end if;
    if left_ > 0 then return (r::jsonb||jsonb_build_object('devLeft',left_))::json; end if;
  elsif e='' and r->>'token' is not null then perform erp_dev_note(_company,_dev,_username,_ua,true); end if;
  return r;
end $$;
create or replace function erp_login_otp3(_username text,_password text,_company uuid,_otp text,_dev text,_ua text) returns json language plpgsql security definer as $$
declare r json; e text; left_ int;
begin
  if erp_dev_locked(_company,_dev) then return json_build_object('error','DEVICE_LOCKED:'||left(coalesce(_dev,''),6)); end if;
  r := erp_login_otp(_username,_password,_company,_otp); e := coalesce(r->>'error','');
  if e like 'BAD_CREDENTIALS%' or e like 'BAD_OTP%' then left_ := erp_dev_note(_company,_dev,_username,_ua,false);
    if left_ = -1 then return json_build_object('error','DEVICE_LOCKED:'||left(coalesce(_dev,''),6)); end if;
  elsif e='' and r->>'token' is not null then perform erp_dev_note(_company,_dev,_username,_ua,true); end if;
  return r;
end $$;
grant execute on function erp_login3(text,text,uuid,text,text) to anon, authenticated;
grant execute on function erp_login_otp3(text,text,uuid,text,text,text) to anon, authenticated;
create or replace function erp_dev_list(_token text) returns json language plpgsql security definer stable as $$
declare me erp_users;
begin
  me := erp_auth(_token); if me.role not in ('owner','manager') then raise exception 'FORBIDDEN'; end if;
  return coalesce((select json_agg(json_build_object('dev',left(dev,6),'key',md5(dev),'fails',fails,'locked',locked,'locked_at',locked_at,'last_at',last_at,'ua',ua,'user',last_user,'ip',ip,'unlocked_by',unlocked_by,'unlocked_at',unlocked_at) order by locked desc, last_at desc)
    from erp_dev_lock where company_id=me.company_id and (locked or fails>0 or unlocked_at>now()-interval '30 days')),'[]'::json);
end $$;
create or replace function erp_dev_unlock(_token text,_key text) returns json language plpgsql security definer as $$
declare me erp_users; n int;
begin
  me := erp_auth(_token); if me.role not in ('owner','manager') then raise exception 'FORBIDDEN'; end if;
  update erp_dev_lock set locked=false, fails=0, unlocked_by=coalesce(me.name,me.username), unlocked_at=now() where company_id=me.company_id and md5(dev)=_key;
  get diagnostics n = row_count; return json_build_object('ok',n>0);
end $$;
grant execute on function erp_dev_list(text) to anon, authenticated;
grant execute on function erp_dev_unlock(text,text) to anon, authenticated;
select 'ja_ok' as status;
