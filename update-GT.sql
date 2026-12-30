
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
