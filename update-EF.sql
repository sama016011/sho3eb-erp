-- ===== EF: public QR menu (restaurants/cafes). Safe to re-run =====
create or replace function erp_menu_get(_company uuid) returns json language plpgsql security definer stable as $$
declare m jsonb;
begin
  select data->'v' into m from erp_docs where company_id=_company and collection='kv' and id='menucfg';
  if m is null or coalesce(m->>'on','')<>'true' then return json_build_object('ok',false); end if;
  return json_build_object('ok',true,'cfg',m,
    'cur',(select data->'v' from erp_docs where company_id=_company and collection='kv' and id='currency'),
    'items',(select coalesce(json_agg(json_build_object('id',p.id,'name',p.data->>'name','en',p.data->>'nameEn',
        'price',coalesce(nullif(p.data->>'price','')::numeric,0),'cat',coalesce(p.data->>'category',''),
        'desc',coalesce(p.data->>'menuDesc',p.data->>'webDesc'),'img',(coalesce(p.data->>'hasImg','')='true' or (p.data ? 'img')),
        'cal',p.data->>'cal','tag',p.data->>'menuTag') order by p.data->>'name'),'[]'::json)
      from erp_docs p where p.company_id=_company and p.collection='product'
        and coalesce(p.data->>'active','true')<>'false' and coalesce(p.data->>'raw','false')<>'true'
        and coalesce(p.data->>'menu','')<>'hide'
        and (jsonb_array_length(coalesce(m->'cats','[]'::jsonb))=0 or (m->'cats') ? coalesce(p.data->>'category',''))));
end $$;
create or replace function erp_menu_imgs(_company uuid,_ids text[]) returns json language plpgsql security definer stable as $$
begin
  if not exists(select 1 from erp_docs where company_id=_company and collection='kv' and id='menucfg' and coalesce(data->'v'->>'on','')='true' and coalesce(data->'v'->>'imgs','true')<>'false') then return '[]'::json; end if;
  return coalesce((select json_agg(json_build_object('id',p.id,'img',coalesce(i.data->>'img',p.data->>'img'))) from erp_docs p
     left join erp_docs i on i.company_id=p.company_id and i.collection='pimg' and i.id=p.id
     where p.company_id=_company and p.collection='product' and p.id = any(_ids[1:40]) and coalesce(p.data->>'menu','')<>'hide'),'[]'::json);
end $$;
grant execute on function erp_menu_get(uuid) to anon, authenticated;
grant execute on function erp_menu_imgs(uuid,text[]) to anon, authenticated;
select 'ef_ok';
