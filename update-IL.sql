-- ===== IL: 🔒 the company logo is changed only from the super-admin panel (erp_company_update2). Company owners/managers can no longer
-- set or clear it from the company's own settings — enforced on the server, not only hidden in the screen.
create or replace function erp_company_logo_set(_token text,_logo text)
returns json language plpgsql security definer as $$
begin
  perform erp_auth(_token);
  raise exception 'LOGO_SUPER_ONLY: تغيير الشعار من واجهة المشرف فقط';
end $$;
grant execute on function erp_company_logo_set(text,text) to anon, authenticated;
