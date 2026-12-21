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
