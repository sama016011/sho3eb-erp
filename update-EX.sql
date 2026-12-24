-- ===== EX: table QR ordering — the guest orders from the menu of their table; prices are taken from the products on the server, never from the browser
create or replace function erp_menu_order(_company uuid,_table text,_items jsonb,_note text default '',_name text default '') returns json language plpgsql security definer as $$
declare cfg jsonb; tax numeric; it jsonb; p jsonb; items jsonb := '[]'::jsonb; sub numeric := 0; vat numeric := 0; q numeric; pr numeric; no text; n int; tok text; recent int; nowms numeric := floor(extract(epoch from now())*1000);
begin
  select data->'v' into cfg from erp_docs where company_id=_company and collection='kv' and id='menucfg';
  if cfg is null or coalesce(cfg->>'on','')<>'true' or coalesce(cfg->>'tableOrder','')<>'true' then raise exception 'MENU_ORDER_OFF'; end if;
  _table := left(btrim(coalesce(_table,'')),20);
  if _table='' then raise exception 'NO_TABLE'; end if;
  if jsonb_array_length(coalesce(cfg->'tables','[]'::jsonb))>0 and not ((cfg->'tables') ? _table) then raise exception 'NO_TABLE'; end if;
  if jsonb_typeof(_items)<>'array' or jsonb_array_length(_items)=0 or jsonb_array_length(_items)>60 then raise exception 'BAD_ITEMS'; end if;
  select count(*) into recent from erp_docs where company_id=_company and collection='tableorder' and data->>'table'=_table and coalesce((data->>'at')::numeric,0) > nowms-120000;
  if recent>=5 then raise exception 'TOO_MANY'; end if;
  tax := coalesce((select (data->>'v')::numeric from erp_docs where company_id=_company and collection='kv' and id='tax'),0);
  for it in select * from jsonb_array_elements(_items) loop
    select data into p from erp_docs where company_id=_company and collection='product' and id=(it->>'id');
    if p is null or coalesce(p->>'active','true')='false' or coalesce(p->>'menu','')='hide' then continue; end if;
    q := least(greatest(round(coalesce(nullif(it->>'qty','')::numeric,1)),1),50);
    pr := coalesce(nullif(p->>'price','')::numeric,0);
    items := items || jsonb_build_array(jsonb_build_object('productId',it->>'id','name',p->>'name','qty',q,'price',pr,'taxable',coalesce(p->>'taxable','true')<>'false','note',left(coalesce(it->>'note',''),120)));
    sub := sub + q*pr;
    if coalesce(p->>'taxable','true')<>'false' then vat := vat + q*pr*tax/100; end if;
  end loop;
  if jsonb_array_length(items)=0 then raise exception 'BAD_ITEMS'; end if;
  vat := round(vat,2);
  select count(*)+1 into n from erp_docs where company_id=_company and collection='tableorder';
  no := 'TO-'||lpad(n::text,5,'0');
  while exists(select 1 from erp_docs where company_id=_company and collection='tableorder' and id=no) loop n := n+1; no := 'TO-'||lpad(n::text,5,'0'); end loop;
  tok := md5(random()::text||clock_timestamp()::text||no);
  perform erp_site_put(_company,'tableorder',no,jsonb_build_object('no',no,'table',_table,'items',items,'sub',round(sub,2),'vat',vat,'total',round(sub+vat,2),
    'note',left(coalesce(_note,''),300),'name',left(coalesce(_name,''),60),'status','new','tok',tok,'at',nowms,'log',jsonb_build_array(jsonb_build_object('s','new','at',nowms))));
  return json_build_object('no',no,'tok',tok,'sub',round(sub,2),'vat',vat,'total',round(sub+vat,2),'items',jsonb_array_length(items));
end $$;
create or replace function erp_menu_order_status(_company uuid,_no text,_tok text) returns json language plpgsql security definer stable as $$
declare d jsonb;
begin
  select data into d from erp_docs where company_id=_company and collection='tableorder' and id=_no;
  if d is null or coalesce(d->>'tok','')<>coalesce(_tok,'') then return json_build_object('ok',false); end if;
  return json_build_object('ok',true,'no',d->>'no','table',d->>'table','status',d->>'status','total',d->'total','sub',d->'sub','vat',d->'vat','items',d->'items','log',d->'log','paid',coalesce(d->>'paid','false'));
end $$;
grant execute on function erp_menu_order(uuid,text,jsonb,text,text) to anon, authenticated;
grant execute on function erp_menu_order_status(uuid,text,text) to anon, authenticated;
select 'ex_menu_order_ok' as status;
