
-- ===== GQ: table QR — call the waiter / ask for the bill / online payment note (guest side, validated by the order token) =====
create or replace function erp_menu_call(_company uuid,_table text,_kind text,_no text default '',_tok text default '') returns json language plpgsql security definer as $$
declare cfg jsonb; recent int; nowms numeric := floor(extract(epoch from now())*1000); xid text; o jsonb;
begin
  select data->'v' into cfg from erp_docs where company_id=_company and collection='kv' and id='menucfg';
  if cfg is null or coalesce(cfg->>'on','')<>'true' or coalesce(cfg->>'tableOrder','')<>'true' then raise exception 'MENU_ORDER_OFF'; end if;
  _table := left(btrim(coalesce(_table,'')),20);
  if _table='' then raise exception 'NO_TABLE'; end if;
  if jsonb_array_length(coalesce(cfg->'tables','[]'::jsonb))>0 and not ((cfg->'tables') ? _table) then raise exception 'NO_TABLE'; end if;
  _kind := case when _kind in ('waiter','bill','pay') then _kind else 'waiter' end;
  if coalesce(_no,'')<>'' then
    select data into o from erp_docs where company_id=_company and collection='tableorder' and id=_no;
    if o is null or coalesce(o->>'tok','')<>coalesce(_tok,'') then _no := ''; end if;
  end if;
  select count(*) into recent from erp_docs where company_id=_company and collection='tablecall' and data->>'table'=_table and data->>'kind'=_kind and coalesce((data->>'at')::numeric,0) > nowms-90000;
  if recent>=1 then return json_build_object('ok',true,'dup',true); end if;
  xid := 'TC-'||nowms::bigint||'-'||substr(md5(random()::text),1,4);
  perform erp_site_put(_company,'tablecall',xid,jsonb_build_object('table',_table,'kind',_kind,'no',coalesce(_no,''),'at',nowms,'status','new'));
  return json_build_object('ok',true);
end $$;
grant execute on function erp_menu_call(uuid,text,text,text,text) to anon, authenticated;

create or replace function erp_menu_paynote(_company uuid,_no text,_tok text,_pid text,_st text default '') returns json language plpgsql security definer as $$
declare o jsonb; nowms numeric := floor(extract(epoch from now())*1000);
begin
  select data into o from erp_docs where company_id=_company and collection='tableorder' and id=_no;
  if o is null or coalesce(o->>'tok','')<>coalesce(_tok,'') then raise exception 'NOT_FOUND'; end if;
  if coalesce(o->>'status','') in ('paid','cancelled') then return json_build_object('ok',true,'status',o->>'status'); end if;
  if coalesce(_pid,'')<>'' and coalesce(o->>'payVerified','')<>'true' then
    perform erp_site_put(_company,'tableorder',_no,o || jsonb_build_object('payRef',left(_pid,80),'payStatus',left(coalesce(_st,''),20),'payNoteAt',nowms));
    perform erp_site_put(_company,'tablecall','TC-'||nowms::bigint||'-p',jsonb_build_object('table',o->>'table','kind','pay','no',_no,'at',nowms,'status','new'));
  end if;
  return json_build_object('ok',true);
end $$;
grant execute on function erp_menu_paynote(uuid,text,text,text,text) to anon, authenticated;
