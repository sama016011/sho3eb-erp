-- ===== IT: 🏷️ public price lookup for commercial price-checker devices (web mode / JSON API). Read-only, works only when the company
-- enabled «public price lookup» in the price-checker screen settings (kv pccfg.public = true). Safe to re-run =====
create or replace function erp_price_lookup(_company uuid,_bc text default null,_br text default null) returns json
language plpgsql security definer stable as $$
declare cfg jsonb; p record; lst text; bc text; brd jsonb; img text; sh jsonb; offs json;
begin
  select data->'v' into cfg from erp_docs where company_id=_company and collection='kv' and id='pccfg';
  if cfg is null or coalesce(cfg->>'public','')<>'true' then return json_build_object('ok',false,'err','DISABLED'); end if;
  select data into brd from erp_docs where company_id=_company and collection='branch' and id=_br;
  select x->>'code' into lst from erp_docs d, jsonb_array_elements(case when jsonb_typeof(d.data->'v')='array' then d.data->'v' else '[]'::jsonb end) x
    where d.company_id=_company and d.collection='kv' and d.id='pricelists' and x->>'branchId'=_br limit 1;
  if coalesce(_bc,'')='' then
    return json_build_object('ok',true,'meta',json_build_object(
      'company',(select name from erp_companies where id=_company),'logo',(select logo from erp_companies where id=_company),
      'branch',brd->>'name','country',brd->>'country','list',lst,
      'cfg',cfg-'pin',
      'tax',(select data->'v' from erp_docs where company_id=_company and collection='kv' and id='tax'),
      'countries',(select data->'v' from erp_docs where company_id=_company and collection='kv' and id='countries'),
      'scale',(select data->'v' from erp_docs where company_id=_company and collection='kv' and id='scalecfg')));
  end if;
  bc := trim(_bc);
  select id,data into p from erp_docs where company_id=_company and collection='product' and coalesce(data->>'active','true')<>'false'
    and (data->>'sku'=bc or data->>'code'=bc or coalesce(data->'barcodes','[]'::jsonb) ? bc
         or (length(bc)<=6 and ltrim(bc,'0')<>'' and (data->>'plu'=bc or ltrim(coalesce(data->>'plu',''),'0')=ltrim(bc,'0') or ltrim(coalesce(data->>'sku',''),'0')=ltrim(bc,'0'))))
    order by (data->>'sku'=bc) desc limit 1;
  if p.id is null then return json_build_object('ok',true,'found',false); end if;
  select coalesce(i.data->>'img',p.data->>'img') into img from erp_docs i where i.company_id=_company and i.collection='pimg' and i.id=p.id;
  if coalesce(cfg->>'shelf','true')<>'false' then
    select x into sh from erp_docs d, jsonb_array_elements(case when jsonb_typeof(d.data->'v')='array' then d.data->'v' else '[]'::jsonb end) with ordinality t(x,n)
      where d.company_id=_company and d.collection='kv' and d.id='shelves' and trim(x->>'bc')=trim(coalesce(p.data->>'sku',p.data->>'code',''))
      order by (coalesce(x->>'wh','')=coalesce(_br,'')) desc, n desc limit 1;
  end if;
  select coalesce(json_agg(json_build_object('kind',o.data->>'kind','line',l)),'[]'::json) into offs
    from erp_docs o, jsonb_array_elements(coalesce(o.data->'lines','[]'::jsonb)) l
    where o.company_id=_company and o.collection='offer' and o.data->>'status'='confirmed' and coalesce(o.data->>'enabled','true')<>'false'
      and (l->>'productId'=p.id or l->>'getPid'=p.id)
      and (coalesce(o.data->>'from','')='' or left(o.data->>'from',10)<=to_char(now() at time zone 'Asia/Riyadh','YYYY-MM-DD'))
      and (coalesce(o.data->>'to','')='' or left(o.data->>'to',10)>=to_char(now() at time zone 'Asia/Riyadh','YYYY-MM-DD'))
      and (jsonb_array_length(coalesce(o.data->'lists','[]'::jsonb))=0 or (lst is not null and (o.data->'lists') ? lst));
  return json_build_object('ok',true,'found',true,'p',json_build_object('id',p.id,'name',p.data->>'name','nameEn',p.data->>'nameEn','brand',p.data->>'brand',
      'unit',p.data->>'unit','size',p.data->>'size','sku',p.data->>'sku','code',p.data->>'code','category',p.data->>'category','price',p.data->'price',
      'lp',case when lst is null then null else p.data->'lp'->lst end,'cprice',p.data->'cprice','taxable',p.data->'taxable','taxPct',p.data->'taxPct',
      'byWeight',p.data->'byWeight','plu',p.data->>'plu','img',img),
    'shelf',case when sh is null then null else concat_ws('-',nullif(sh->>'line',''),nullif(sh->>'stand',''),nullif(sh->>'shelf','')) end,
    'offers',offs);
end $$;
grant execute on function erp_price_lookup(uuid,text,text) to anon, authenticated;
