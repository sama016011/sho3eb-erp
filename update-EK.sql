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
