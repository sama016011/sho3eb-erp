-- Sho3eb ERP local server schema (base + perf + v4 common). Safe to re-run.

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
  if w is not null and coalesce((w->>'published')::boolean,false) then return w; end if;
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
    'branches',case when coalesce((w->>'showBranches')::boolean,false) then (select coalesce(json_agg(json_build_object('name',data->>'name','address',data->>'address','phone',data->>'phone','city',data->>'city')),'[]'::json)
        from erp_docs where company_id=_company and collection='branch') else '[]'::json end);
end $$;

create or replace function erp_site_products(_company uuid,_q text,_cat text,_ids text[],_offset int,_limit int,_token text default null)
returns json language plpgsql security definer stable as $$
declare w jsonb;
begin
  w := erp_site_ok(_company,_token);
  if w is null or coalesce((w->>'showProducts')::boolean,true)=false then return '[]'::json; end if;
  return coalesce((select json_agg(json_build_object('id',id,'name',data->>'name','price',data->'price','cat',data->>'category','brand',data->>'brand',
      'unit',data->>'unit','sku',data->>'sku','img',coalesce((data->>'hasImg')::boolean,false) or (data ? 'img'),'tx',coalesce(data->>'taxable','true')<>'false',
      'av',coalesce(data->>'track','true')='false' or coalesce((data->>'stock')::numeric,0)>0,'desc',data->>'webDesc') order by o)
    from (select id,data,row_number() over (order by data->>'name') o from erp_docs where company_id=_company and collection='product'
      and coalesce(data->>'active','true')<>'false' and coalesce(data->>'raw','false')<>'true' and coalesce(data->>'kind','sale') in ('sale','service')
      and coalesce(data->>'web','')<>'hide' and not (coalesce(w->'hideCats','[]'::jsonb) ? coalesce(data->>'category',''))
      and (_ids is null or id = any(_ids))
      and (coalesce(_q,'')='' or data->>'name' ilike '%'||_q||'%' or data->>'sku'=_q)
      and (coalesce(_cat,'')='' or data->>'category'=_cat)
      and (coalesce((w->>'hideOut')::boolean,false)=false or coalesce(data->>'track','true')='false' or coalesce((data->>'stock')::numeric,0)>0)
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
