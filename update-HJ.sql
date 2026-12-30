
-- ===== HJ: split bill & tips from the QR table (partial online payments) + customer feedback links. Safe to re-run =====
create or replace function erp_menu_paypart(_company uuid,_no text,_tok text,_pid text,_amt numeric,_tip numeric default 0,_st text default '') returns json language plpgsql security definer as $$
declare o jsonb; parts jsonb; nowms numeric := floor(extract(epoch from now())*1000);
begin
  select data into o from erp_docs where company_id=_company and collection='tableorder' and id=_no;
  if o is null or coalesce(o->>'tok','')<>coalesce(_tok,'') then raise exception 'NOT_FOUND'; end if;
  if coalesce(o->>'status','') in ('paid','cancelled') then return json_build_object('ok',true,'status',o->>'status'); end if;
  if coalesce(_pid,'')='' or coalesce(_amt,0)<=0 or _amt>100000 or coalesce(_tip,0)<0 or coalesce(_tip,0)>10000 then raise exception 'BAD_PAY'; end if;
  parts := coalesce(o->'payParts','[]'::jsonb);
  if exists(select 1 from jsonb_array_elements(parts) x where x->>'pid'=_pid) then return json_build_object('ok',true,'dup',true); end if;
  if jsonb_array_length(parts)>=20 then raise exception 'TOO_MANY'; end if;
  parts := parts || jsonb_build_array(jsonb_build_object('pid',left(_pid,80),'amt',round(_amt,2),'tip',round(coalesce(_tip,0),2),'st',left(coalesce(_st,''),20),'at',nowms));
  perform erp_site_put(_company,'tableorder',_no,o || jsonb_build_object('payParts',parts,'payNoteAt',nowms));
  perform erp_site_put(_company,'tablecall','TC-'||nowms::bigint||'-q',jsonb_build_object('table',o->>'table','kind','pay','no',_no,'at',nowms,'status','new'));
  return json_build_object('ok',true,'parts',jsonb_array_length(parts));
end $$;
grant execute on function erp_menu_paypart(uuid,text,text,text,numeric,numeric,text) to anon, authenticated;

create or replace function erp_menu_order_status(_company uuid,_no text,_tok text) returns json language plpgsql security definer stable as $$
declare d jsonb;
begin
  select data into d from erp_docs where company_id=_company and collection='tableorder' and id=_no;
  if d is null or coalesce(d->>'tok','')<>coalesce(_tok,'') then return json_build_object('ok',false); end if;
  return json_build_object('ok',true,'no',d->>'no','table',d->>'table','status',d->>'status','total',d->'total','sub',d->'sub','vat',d->'vat','items',d->'items','log',d->'log','paid',coalesce(d->>'paid','false'),
    'payParts',coalesce(d->'payParts','[]'::jsonb),'fb',exists(select 1 from erp_docs where company_id=_company and collection='feedback' and id='FB-'||_no));
end $$;
grant execute on function erp_menu_order_status(uuid,text,text) to anon, authenticated;

-- feedback: a request («fbreq», created by staff with a random token) or a QR table order (its own token)
create or replace function erp_fb_get(_company uuid,_id text,_tok text) returns json language plpgsql security definer stable as $$
declare r jsonb; nm text;
begin
  select data->'v'->>'title' into nm from erp_docs where company_id=_company and collection='kv' and id='menucfg';
  if _id like 'TO-%' then select data into r from erp_docs where company_id=_company and collection='tableorder' and id=_id;
  else select data into r from erp_docs where company_id=_company and collection='fbreq' and id=_id; end if;
  if r is null or coalesce(r->>'tok','')<>coalesce(_tok,'') or length(coalesce(_tok,''))<8 then return json_build_object('ok',false); end if;
  return json_build_object('ok',true,'no',coalesce(r->>'no',_id),'name',coalesce(r->>'name',''),'title',coalesce(nm,''),'done',exists(select 1 from erp_docs where company_id=_company and collection='feedback' and id='FB-'||_id));
end $$;
grant execute on function erp_fb_get(uuid,text,text) to anon, authenticated;

create or replace function erp_fb_submit(_company uuid,_id text,_tok text,_rating int,_comment text default '',_tags jsonb default '[]'::jsonb,_name text default '') returns json language plpgsql security definer as $$
declare r jsonb; ch text; nowms numeric := floor(extract(epoch from now())*1000);
begin
  if _id like 'TO-%' then select data into r from erp_docs where company_id=_company and collection='tableorder' and id=_id; ch := 'qr';
  else select data into r from erp_docs where company_id=_company and collection='fbreq' and id=_id; ch := coalesce(r->>'ch','web'); end if;
  if r is null or coalesce(r->>'tok','')<>coalesce(_tok,'') or length(coalesce(_tok,''))<8 then raise exception 'NOT_FOUND'; end if;
  if exists(select 1 from erp_docs where company_id=_company and collection='feedback' and id='FB-'||_id) then return json_build_object('ok',true,'dup',true); end if;
  if _rating is null or _rating<1 or _rating>5 then raise exception 'BAD_RATING'; end if;
  if jsonb_typeof(coalesce(_tags,'[]'::jsonb))<>'array' then _tags := '[]'::jsonb; end if;
  perform erp_site_put(_company,'feedback','FB-'||_id,jsonb_build_object('ref',_id,'no',coalesce(r->>'no',_id),'ch',ch,'rating',_rating,'comment',left(coalesce(_comment,''),600),'tags',_tags,
     'name',left(coalesce(nullif(_name,''),r->>'name',''),60),'mobile',coalesce(r->>'mobile',''),'table',coalesce(r->>'table',''),'party',coalesce(r->>'party',''),'at',nowms,'status',case when _rating<=2 then 'open' else 'ok' end));
  if _rating<=2 then perform erp_site_put(_company,'tablecall','TC-'||nowms::bigint||'-f',jsonb_build_object('table',coalesce(r->>'table',''),'kind','complaint','no',_id,'at',nowms,'status','new','rating',_rating)); end if;
  return json_build_object('ok',true);
end $$;
grant execute on function erp_fb_submit(uuid,text,text,int,text,jsonb,text) to anon, authenticated;
