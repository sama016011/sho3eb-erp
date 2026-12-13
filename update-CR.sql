
-- ===== CR: professional shipping rules for the online store (free first order, limited-time free shipping, per-zone, categories, express, COD fee). Safe to re-run =====
create or replace function erp_site_ship(_company uuid,w jsonb,m text,items jsonb,sub numeric,disc numeric,_o jsonb,cp jsonb)
returns jsonb language plpgsql security definer stable as $$
declare S jsonb := coalesce(w->'ship','{}'::jsonb); z jsonb; base numeric := 0; fee numeric := 0; exf numeric := 0; codf numeric := 0; why text := ''; qty numeric := 0;
  td text := erp_site_today(); P jsonb := S->'promo'; F jsonb := S->'freeFirst'; XP jsonb := S->'express'; net numeric := sub-disc; allfree boolean; first boolean;
begin
  if coalesce(_o->>'method','delivery')='pickup' then return jsonb_build_object('fee',0,'base',0,'express',0,'cod',0,'free',true,'why','pickup'); end if;
  select x into z from jsonb_array_elements(coalesce(S->'zones','[]'::jsonb)) x where x->>'name'=_o->>'zone' limit 1;
  if z is null and jsonb_array_length(coalesce(S->'zones','[]'::jsonb))>0 then raise exception 'BAD_ZONE'; end if;
  select coalesce(sum((x->>'qty')::numeric),0) into qty from jsonb_array_elements(items) x;
  base := coalesce((z->>'fee')::numeric,0) + greatest(0,qty-1)*coalesce((S->>'perItem')::numeric,0);
  if coalesce((S->>'maxFee')::numeric,0)>0 then base := least(base,(S->>'maxFee')::numeric); end if;
  fee := base;
  first := m is not null and not exists(select 1 from erp_docs where company_id=_company and collection='weborder' and data->>'cust'=m and coalesce(data->>'status','')<>'cancelled');
  select coalesce(bool_and(coalesce(x->>'freeShip','')='true'),false) into allfree from jsonb_array_elements(items) x;
  if cp is not null and cp->>'freeShip'='true' then fee := 0; why := 'coupon';
  elsif coalesce(F->>'on','')='true' and first and net >= coalesce((F->>'min')::numeric,0) then fee := 0; why := 'first';
  elsif coalesce(P->>'on','')='true' and td >= coalesce(nullif(P->>'from',''),'0000') and td <= coalesce(nullif(P->>'to',''),'9999')
        and net >= coalesce((P->>'min')::numeric,0)
        and (jsonb_array_length(coalesce(P->'zones','[]'::jsonb))=0 or (P->'zones') ? coalesce(_o->>'zone','')) then fee := 0; why := 'promo';
  elsif coalesce((z->>'freeOver')::numeric,0)>0 and net >= (z->>'freeOver')::numeric then fee := 0; why := 'zone';
  elsif coalesce((S->>'freeOver')::numeric,0)>0 and net >= (S->>'freeOver')::numeric then fee := 0; why := 'over';
  elsif allfree and jsonb_array_length(items)>0 then fee := 0; why := 'items';
  end if;
  if coalesce(_o->>'speed','')='express' and coalesce(XP->>'on','')='true' then
    exf := coalesce((z->>'express')::numeric, (XP->>'fee')::numeric, 0);
    if why<>'' and coalesce(XP->>'freeToo','')='true' then exf := 0; end if;
  end if;
  if coalesce(_o->>'pay','cod')='cod' then codf := coalesce((S->>'codFee')::numeric,0); end if;
  return jsonb_build_object('fee',fee+exf+codf,'base',base,'ship',fee,'express',exf,'cod',codf,'free',fee=0,'why',why,'first',first,
    'days',case when coalesce(_o->>'speed','')='express' and coalesce(XP->>'on','')='true' then coalesce(z->>'expressDays',XP->>'days') else z->>'days' end);
end $$;
revoke execute on function erp_site_ship(uuid,jsonb,text,jsonb,numeric,numeric,jsonb,jsonb) from public, anon, authenticated;

-- items + discounts priced on the server (shared by quote and order)
create or replace function erp_site_price(_company uuid,w jsonb,m text,_o jsonb) returns jsonb language plpgsql security definer stable as $$
declare it jsonb; r record; items jsonb := '[]'::jsonb; sub numeric := 0; cp jsonb; disc numeric := 0; fd numeric := 0; fo jsonb; cats jsonb := coalesce(w->'ship'->'freeCats','[]'::jsonb);
begin
  for it in select * from jsonb_array_elements(coalesce(_o->'items','[]'::jsonb)) loop
    select * into r from erp_site_items(_company,w) i where i.id=it->>'id';
    if r.id is null then raise exception 'ITEM_GONE:%',it->>'id'; end if;
    if coalesce((it->>'q')::numeric,0)<=0 then continue; end if;
    if coalesce(w->>'backorder','')<>'true' and r.qty < (it->>'q')::numeric then raise exception 'NO_STOCK:%',r.d->>'name'; end if;
    items := items || jsonb_build_object('productId',r.id,'name',r.d->>'name','sku',r.d->>'sku','qty',(it->>'q')::numeric,'price',r.price,'taxable',coalesce(r.d->>'taxable','true')<>'false','offer',r.offer,
      'freeShip',coalesce(r.d->>'freeShip','')='true' or (coalesce(r.d->>'category','')<>'' and cats ? (r.d->>'category')));
    sub := sub + r.price*(it->>'q')::numeric;
  end loop;
  if jsonb_array_length(items)=0 then raise exception 'EMPTY'; end if;
  cp := erp_site_coupon_calc(_company,w,_o->>'coupon',sub,m); if cp is not null then disc := (cp->>'disc')::numeric; end if;
  fo := w->'first';
  if m is not null and coalesce(fo->>'on','')='true' and sub >= coalesce((fo->>'min')::numeric,0) and (cp is null or coalesce(fo->>'combine','')='true')
     and not exists(select 1 from erp_docs where company_id=_company and collection='weborder' and data->>'cust'=m and coalesce(data->>'status','')<>'cancelled') then
    fd := case when fo->>'type'='v' then coalesce((fo->>'value')::numeric,0) else round(sub*coalesce((fo->>'value')::numeric,0)/100,2) end;
    if coalesce((fo->>'cap')::numeric,0)>0 then fd := least(fd,(fo->>'cap')::numeric); end if;
    fd := greatest(0,least(fd,sub-disc)); disc := disc+fd;
  end if;
  return jsonb_build_object('items',items,'sub',sub,'disc',disc,'fd',fd,'cp',cp);
end $$;
revoke execute on function erp_site_price(uuid,jsonb,text,jsonb) from public, anon, authenticated;

-- exact totals before confirming (the checkout shows them live)
create or replace function erp_site_quote(_company uuid,_tok text,_o jsonb) returns json language plpgsql security definer as $$
declare w jsonb; m text; pr jsonb; sh jsonb; tax numeric; vat numeric; sub numeric; disc numeric;
begin
  w := erp_site_ok(_company,null); if w is null then raise exception 'SITE_CLOSED'; end if;
  begin m := case when coalesce(_tok,'')='' then null else erp_site_auth(_company,_tok) end; exception when others then m := null; end;
  pr := erp_site_price(_company,w,m,_o); sub := (pr->>'sub')::numeric; disc := (pr->>'disc')::numeric;
  sh := erp_site_ship(_company,w,m,pr->'items',sub,disc,_o,pr->'cp');
  tax := coalesce((select (data->>'v')::numeric from erp_docs where company_id=_company and collection='kv' and id='tax'),0);
  select coalesce(sum(case when (x->>'taxable'='true') then (x->>'price')::numeric*(x->>'qty')::numeric else 0 end),0) into vat from jsonb_array_elements(pr->'items') x;
  vat := round(((vat*(case when sub>0 then (sub-disc)/sub else 1 end)) + (sh->>'fee')::numeric) * tax/100,2);
  return json_build_object('sub',sub,'disc',disc,'firstDisc',pr->'fd','ship',sh,'vat',vat,'total',round(sub-disc+(sh->>'fee')::numeric+vat,2),
    'minOrder',coalesce((w->'ship'->>'minOrder')::numeric,0));
end $$;
grant execute on function erp_site_quote(uuid,text,jsonb) to anon, authenticated;

create or replace function erp_site_order(_company uuid,_tok text,_o jsonb) returns json language plpgsql security definer as $$
declare w jsonb; m text; u jsonb; it jsonb; items jsonb; sub numeric; vat numeric := 0; tax numeric; cp jsonb; disc numeric; fd numeric; pr jsonb; sh jsonb;
  fee numeric := 0; no text; n int; tot numeric; pay text := coalesce(_o->>'pay','cod'); st jsonb; td text := erp_site_today(); g text := left(coalesce(_o->>'geo',''),60);
begin
  w := erp_site_ok(_company,null); if w is null then raise exception 'SITE_CLOSED'; end if;
  m := erp_site_auth(_company,_tok); u := erp_site_doc(_company,'webcust',m);
  tax := coalesce((select (data->>'v')::numeric from erp_docs where company_id=_company and collection='kv' and id='tax'),0);
  pr := erp_site_price(_company,w,m,_o); items := pr->'items'; sub := (pr->>'sub')::numeric; disc := (pr->>'disc')::numeric; fd := (pr->>'fd')::numeric; cp := pr->'cp';
  if cp='null'::jsonb then cp := null; end if;
  if sub < coalesce((w->'ship'->>'minOrder')::numeric,0) then raise exception 'MIN_ORDER:%',w->'ship'->>'minOrder'; end if;
  sh := erp_site_ship(_company,w,m,items,sub,disc,_o,cp); fee := (sh->>'fee')::numeric;
  select coalesce(sum(case when (x->>'taxable'='true') then (x->>'price')::numeric*(x->>'qty')::numeric else 0 end),0) into vat from jsonb_array_elements(items) x;
  vat := round(((vat*(case when sub>0 then (sub-disc)/sub else 1 end)) + fee) * tax/100,2);
  tot := round(sub-disc+fee+vat,2);
  select count(*)+1 into n from erp_docs where company_id=_company and collection='weborder';
  no := 'W-'||lpad(n::text,5,'0');
  while erp_site_doc(_company,'weborder',no) is not null loop n := n+1; no := 'W-'||lpad(n::text,5,'0'); end loop;
  perform erp_site_put(_company,'weborder',no,jsonb_build_object('no',no,'cust',m,'name',u->>'name','mobile',m,'email',u->>'email','items',items,'sub',sub,'disc',disc,'coupon',cp->>'code','firstDisc',fd,
    'method',coalesce(_o->>'method','delivery'),'zone',_o->>'zone','address',_o->'address','shipFee',fee,'ship',sh,'speed',coalesce(_o->>'speed','std'),'vat',vat,'total',tot,'pay',pay,'note',left(coalesce(_o->>'note',''),500),'branch',_o->>'branch','geo',g,
    'status',case when pay in ('cod','bank','pickup') then 'new' else 'pending_pay' end,'at',extract(epoch from now())*1000,'log',jsonb_build_array(jsonb_build_object('s','new','at',extract(epoch from now())*1000))));
  perform erp_site_put(_company,'webcust',m,u || jsonb_build_object('orders',coalesce((u->>'orders')::int,0)+1,'address',_o->'address','lastOrder',extract(epoch from now())*1000));
  update erp_docs set data=data||'{"converted":true}'::jsonb where company_id=_company and collection='webcart' and id=m;
  st := erp_site_doc(_company,'webstat',td); st := erp_jinc(st,'orders',null,1); st := erp_jinc(st,'revenue',null,tot);
  if g<>'' then st := erp_jinc(st,'go',g,1); st := erp_jinc(st,'gr',g,tot); end if;
  for it in select * from jsonb_array_elements(items) loop st := erp_jinc(st,'bought',it->>'productId',(it->>'qty')::numeric); end loop;
  perform erp_site_put(_company,'webstat',td,st);
  return json_build_object('no',no,'total',tot,'sub',sub,'disc',disc,'firstDisc',fd,'shipFee',fee,'ship',sh,'vat',vat,'pay',pay);
end $$;
grant execute on function erp_site_order(uuid,text,jsonb) to anon, authenticated;
select 'cr_common_ok' as status;
