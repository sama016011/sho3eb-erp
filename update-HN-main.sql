-- HN (main server S1 only — run in Supabase → SQL Editor):
--  1) more than one super-admin user (the first super admin manages the others)
--  2) a private key/value store for the super-admin panel (trial copies registry, feasibility studies, super-user permissions)
create or replace function erp_super_primary() returns uuid language sql security definer stable as $$
  select id from erp_users where is_super order by created_at, id limit 1 $$;

create or replace function erp_super_users(_token text)
returns json language plpgsql security definer stable as $$
declare me erp_users; begin me:=erp_auth_super(_token);
  return coalesce((select json_agg(json_build_object('id',u.id,'username',u.username,'name',u.name,'active',u.active,'created_at',u.created_at,
     'primary',u.id=erp_super_primary(),'me',u.id=me.id) order by u.created_at) from erp_users u where u.is_super),'[]'::json);
end $$;

create or replace function erp_super_user_save(_token text,_id uuid,_username text,_password text,_name text,_active boolean)
returns json language plpgsql security definer as $$
declare me erp_users; un text := lower(trim(coalesce(_username,''))); nid uuid;
begin
  me:=erp_auth_super(_token);
  if me.id<>erp_super_primary() then raise exception 'ONLY_PRIMARY_SUPER'; end if;
  if _id is null then
    if un='' or coalesce(_password,'')='' then raise exception 'MISSING'; end if;
    if length(_password)<8 then raise exception 'WEAK_PASSWORD'; end if;
    if exists(select 1 from erp_users where username=un) then raise exception 'USERNAME_TAKEN'; end if;
    insert into erp_users(company_id,username,pass_hash,name,role,is_super,active)
      values(null,un,crypt(_password,gen_salt('bf')),coalesce(nullif(trim(_name),''),un),'owner',true,coalesce(_active,true)) returning id into nid;
    return json_build_object('ok',true,'id',nid);
  end if;
  if not exists(select 1 from erp_users where id=_id and is_super) then raise exception 'NOT_FOUND'; end if;
  if _id=me.id and _active is false then raise exception 'CANNOT_DISABLE_SELF'; end if;
  if coalesce(_password,'')<>'' and length(_password)<8 then raise exception 'WEAK_PASSWORD'; end if;
  update erp_users set name=coalesce(nullif(trim(_name),''),name),active=coalesce(_active,active),
    pass_hash=case when coalesce(_password,'')<>'' then crypt(_password,gen_salt('bf')) else pass_hash end where id=_id;
  if _active is false then delete from erp_sessions where user_id=_id; end if;
  return json_build_object('ok',true,'id',_id);
end $$;

create or replace function erp_super_kv_get(_token text,_k text)
returns json language plpgsql security definer stable as $$
begin perform erp_auth_super(_token);
  return (select v from erp_platform where k='sx:'||coalesce(_k,''))::json; end $$;

create or replace function erp_super_kv_set(_token text,_k text,_v jsonb)
returns json language plpgsql security definer as $$
begin perform erp_auth_super(_token);
  if coalesce(_k,'')='' or length(_k)>120 then raise exception 'BAD_KEY'; end if;
  if _v is null then delete from erp_platform where k='sx:'||_k;
  else insert into erp_platform(k,v) values('sx:'||_k,_v) on conflict(k) do update set v=excluded.v; end if;
  return json_build_object('ok',true); end $$;

revoke execute on function erp_super_primary() from public, anon, authenticated;
grant execute on function erp_super_users(text) to anon, authenticated;
grant execute on function erp_super_user_save(text,uuid,text,text,text,boolean) to anon, authenticated;
grant execute on function erp_super_kv_get(text,text) to anon, authenticated;
grant execute on function erp_super_kv_set(text,text,jsonb) to anon, authenticated;
notify pgrst, 'reload schema';
select 'hn_main_ok' as status;
