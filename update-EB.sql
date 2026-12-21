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
