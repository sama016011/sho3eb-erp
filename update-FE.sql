-- ===== FE: stored user passwords (staff.pw) are returned only to the owner; other roles never receive them and cannot wipe them =====
create or replace function erp_doc_view(_role text,_collection text,_data jsonb) returns jsonb language sql immutable as $$
  select case when _collection='product' then _data - 'img' when _collection='staff' and coalesce(_role,'')<>'owner' then _data - 'pw' else _data end $$;
create or replace function erp_list(_token text,_collection text)
returns json language plpgsql security definer stable as $$
declare me erp_users;
begin
  me := erp_auth(_token);
  return coalesce((select json_agg(json_build_object('id',id,'data',erp_doc_view(me.role,_collection,data),'updated_at',updated_at) order by updated_at desc)
    from erp_docs where company_id = me.company_id and collection = _collection),'[]'::json);
end $$;
create or replace function erp_get_many(_token text,_collection text,_ids text[])
returns json language plpgsql security definer stable as $$
declare me erp_users;
begin
  me := erp_auth(_token);
  return coalesce((select json_agg(json_build_object('id',id,'data',case when _collection='staff' and coalesce(me.role,'')<>'owner' then data - 'pw' else data end))
    from erp_docs where company_id=me.company_id and collection=_collection and id = any(_ids)),'[]'::json);
end $$;
create or replace function erp_list_delta(_token text,_collection text,_since timestamptz)
returns json language plpgsql security definer stable as $$
declare me erp_users;
begin
  me := erp_auth(_token);
  return json_build_object('n',(select count(*) from erp_docs where company_id=me.company_id and collection=_collection),
    'rows',coalesce((select json_agg(json_build_object('id',id,'data',erp_doc_view(me.role,_collection,data),'updated_at',updated_at))
      from erp_docs where company_id=me.company_id and collection=_collection and updated_at > coalesce(_since,'-infinity'::timestamptz)),'[]'::json));
end $$;
-- a save without the password keeps the stored one
create or replace function erp_staff_pw_keep() returns trigger language plpgsql as $$
begin
  if new.collection='staff' and tg_op='UPDATE' and not (new.data ? 'pw') and (old.data ? 'pw') then new.data := new.data || jsonb_build_object('pw',old.data->'pw'); end if;
  return new;
end $$;
drop trigger if exists erp_staff_pw_keep on erp_docs;
create trigger erp_staff_pw_keep before update on erp_docs for each row when (new.collection='staff') execute function erp_staff_pw_keep();
grant execute on function erp_list(text,text) to anon, authenticated;
grant execute on function erp_get_many(text,text,text[]) to anon, authenticated;
grant execute on function erp_list_delta(text,text,timestamptz) to anon, authenticated;
select 'fe_ok' as status;
