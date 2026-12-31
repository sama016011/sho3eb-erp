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
