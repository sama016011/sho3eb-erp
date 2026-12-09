-- ============================================================
-- Sho3eb ERP — تحسين الأداء للأصناف الكثيرة والصور
-- 1) قراءة مستندات محددة   2) كتابة دفعية   3) قائمة الأصناف بدون صور
-- 4) نقل صور الأصناف إلى مجموعة مستقلة 'pimg' (بدون حذف أي صورة)
-- ============================================================

-- 1) قراءة مستندات محددة بالمعرّفات (لتحميل صور الصفوف الظاهرة فقط)
create or replace function erp_get_many(_token text,_collection text,_ids text[])
returns json language plpgsql security definer stable as $$
declare me erp_users;
begin
  me := erp_auth(_token);
  return coalesce((select json_agg(json_build_object('id',id,'data',data))
    from erp_docs where company_id=me.company_id and collection=_collection and id = any(_ids)),'[]'::json);
end $$;

-- 2) كتابة دفعية: _rows = [{"id":"..","data":{..}}, ...]  (id فارغ = جديد)
create or replace function erp_put_many(_token text,_collection text,_rows jsonb)
returns json language plpgsql security definer as $$
declare me erp_users; r jsonb; nid text; ids text[] := '{}';
begin
  me := erp_auth(_token);
  for r in select * from jsonb_array_elements(_rows) loop
    nid := coalesce(nullif(r->>'id',''), encode(gen_random_bytes(8),'hex'));
    insert into erp_docs(company_id,collection,id,data,updated_at)
      values(me.company_id,_collection,nid,r->'data',now())
      on conflict(company_id,collection,id) do update set data=excluded.data, updated_at=now();
    ids := ids || nid;
  end loop;
  return to_json(ids);
end $$;

-- 3) القائمة العامة: الأصناف تُرجع بدون الصورة (حماية من التضخم مستقبلاً)
create or replace function erp_list(_token text,_collection text)
returns json language plpgsql security definer stable as $$
declare me erp_users;
begin
  me := erp_auth(_token);
  return coalesce((select json_agg(json_build_object('id',id,
      'data',case when _collection='product' then data - 'img' else data end,
      'updated_at',updated_at) order by updated_at desc)
    from erp_docs where company_id = me.company_id and collection = _collection),'[]'::json);
end $$;

grant execute on function erp_get_many(text,text,text[]) to anon, authenticated;
grant execute on function erp_put_many(text,text,jsonb)  to anon, authenticated;
grant execute on function erp_list(text,text)            to anon, authenticated;

-- 4) نقل الصور (مرة واحدة): صف الصنف الذي به صورة يُنقل كما هو إلى 'pimg'
--    ثم يُعاد إنشاء صف صنف خفيف بدون الصورة مع العلامة hasImg
update erp_docs set collection='pimg'
 where collection='product' and data ? 'img' and coalesce(data->>'img','')<>'';

insert into erp_docs(company_id,collection,id,data,updated_at)
select company_id,'product',id,(data - 'img') || '{"hasImg":true}'::jsonb, now()
  from erp_docs where collection='pimg' and data ? 'name'
on conflict(company_id,collection,id) do nothing;

-- صور فارغة متبقية داخل الأصناف تُزال
update erp_docs set data = data - 'img' where collection='product' and data ? 'img';
