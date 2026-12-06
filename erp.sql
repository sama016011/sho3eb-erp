-- ============================================================
-- Sho3eb ERP — Supabase schema (v3)
-- نظام بمستويين:
--   • المشرف العام (أنت): الرابط الرئيسي خاص بك لإنشاء الشركات.
--   • كل شركة لها رابطها الخاص (?c=<id>) وبه شاشة دخول فقط (بلا إنشاء شركة).
-- + شعار للبرنامج (المشرف) وشعار لكل شركة (مالك الشركة) + إظهار كلمة المرور (واجهة).
-- آمن لإعادة التشغيل فوق إصدار سابق.
-- التشغيل: Supabase → SQL Editor → New query → الصق الكل → Run
-- ============================================================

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

-- ===================== الدوال =====================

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

-- هل يوجد مشرف عام؟ (لاختيار شاشة الدخول أو أول تهيئة)
create or replace function erp_super_exists()
returns boolean language sql security definer stable as $$ select exists(select 1 from erp_users where is_super) $$;

-- تهيئة المشرف العام (مرة واحدة فقط)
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

-- دخول مستخدمي الشركة (يرفض المشرف العام)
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

-- شعار/هوية الشركة بالـ id أو الاسم المختصر (لشاشة دخول الشركة — متاح للعموم)
drop function if exists erp_company_brand(uuid);
create or replace function erp_company_brand(_key text)
returns json language sql security definer stable as $$
  select json_build_object('name',name,'logo',logo) from erp_companies
   where id::text=_key or link=_key limit 1 $$;

-- شعار البرنامج (المشرف)
create or replace function erp_platform_get()
returns json language sql security definer stable as $$
  select coalesce((select v from erp_platform where k='branding'),'{}'::jsonb)::json $$;
create or replace function erp_platform_set(_token text,_v jsonb)
returns json language plpgsql security definer as $$
declare me erp_users; begin me:=erp_auth_super(_token);
  insert into erp_platform(k,v) values('branding',_v) on conflict(k) do update set v=excluded.v;
  return json_build_object('ok',true); end $$;

-- ===== إدارة الشركات (المشرف فقط) =====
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

-- مالك الشركة يضبط شعار شركته
create or replace function erp_company_logo_set(_token text,_logo text)
returns json language plpgsql security definer as $$
declare me erp_users;
begin
  me := erp_auth(_token);
  if me.role not in ('owner','manager') then raise exception 'FORBIDDEN'; end if;
  update erp_companies set logo=nullif(_logo,'') where id=me.company_id;
  return json_build_object('ok',true);
end $$;

-- ===== إدارة مستخدمي الشركة (كما كانت) =====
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

-- ===== طبقة البيانات (مستندات الشركة) =====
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

-- ===== الصلاحيات =====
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

-- تعطيل إنشاء الشركات العلني القديم (إنشاء الشركات صار للمشرف فقط)
do $$ begin
  if exists(select 1 from pg_proc where proname='erp_bootstrap') then
    revoke execute on function erp_bootstrap(text,text,text) from anon, authenticated;
  end if;
end $$;
-- ============================================================
