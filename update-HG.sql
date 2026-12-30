
-- ===== HG: targeted export of chosen collections (super admin: bulk download of attachments and product images). Safe to re-run =====
create or replace function erp_srv_export_coll(_secret text,_company uuid,_colls text[],_offset int default 0,_limit int default 200)
returns json language plpgsql security definer stable as $$
begin
  perform erp_srv_ok(_secret);
  return coalesce((select json_agg(json_build_object('c',collection,'i',id,'d',data))
    from (select collection,id,data from erp_docs where company_id=_company and collection = any(_colls)
          order by collection,id offset coalesce(_offset,0) limit least(coalesce(_limit,200),500)) t),'[]'::json);
end $$;
grant execute on function erp_srv_export_coll(text,uuid,text[],int,int) to anon, authenticated;
