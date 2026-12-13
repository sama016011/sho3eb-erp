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

-- ===== CP2 (main only): which servers hold which sections of a company =====
alter table erp_companies add column if not exists split jsonb;

create or replace function erp_company_split_set(_token text,_id uuid,_split jsonb)
returns json language plpgsql security definer as $$
declare me erp_users;
begin
  me := erp_auth_super(_token);
  if not exists(select 1 from erp_companies where id=_id) then raise exception 'NOT_FOUND'; end if;
  update erp_companies set split = case when _split is null or jsonb_typeof(_split)<>'object' or jsonb_array_length(coalesce(_split->'parts','[]'::jsonb))=0 then null else _split end where id=_id;
  return json_build_object('ok',true);
end $$;
grant execute on function erp_company_split_set(text,uuid,jsonb) to anon, authenticated;

create or replace function erp_resolve(_key text)
returns json language plpgsql security definer stable as $$
declare c erp_companies; s erp_servers;
begin
  select * into c from erp_companies where link=_key;
  if c.id is null or c.server_code='DELETING' then return null; end if;
  if c.server_code='MOVING' then
    return json_build_object('id',c.id,'name',c.name,'logo',c.logo,'code',c.code,'link',c.link,'moving',true);
  end if;
  select * into s from erp_servers where code=coalesce(c.server_code,'S1');
  return json_build_object('id',c.id,'name',c.name,'logo',c.logo,'code',c.code,'link',c.link,'moving',false,
    'server',json_build_object('code',s.code,'kind',s.kind,'url',s.url,'key',s.anon_key,'online',erp_srv_online(s),
       'alive',(s.code='S1' or coalesce(s.last_seen > now()-interval '3 minutes',false)),'last_seen',s.last_seen),
    'split',(select json_agg(json_build_object('code',s2.code,'name',s2.name,'kind',s2.kind,'url',s2.url,'key',s2.anon_key,'online',erp_srv_online(s2),'cols',p->'cols','role',p->>'role'))
       from jsonb_array_elements(coalesce(c.split->'parts','[]'::jsonb)) p join erp_servers s2 on s2.code=p->>'code'
       where s2.code<>coalesce(c.server_code,'S1') and coalesce(p->>'active','true')='true'));
end $$;
grant execute on function erp_resolve(text) to anon, authenticated;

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
      'admin_pw',coalesce(c.admin_pw,(select d.data->>'pw' from erp_docs d where d.company_id=c.id and d.collection='staff'
             and d.id=(select u.username from erp_users u where u.company_id=c.id and u.role='owner' order by u.created_at limit 1))),
      'created_at',c.created_at) order by c.code) from erp_companies c),'[]'::json);
end $$;
select 'cp2_main_ok' as status;
