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
