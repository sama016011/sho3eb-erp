-- ===== IM: 👤 usernames are unique per company (not across the whole platform) — «sho3eb» can exist in company A and company B.
-- Logins with a company link match the user of that company only; failed-login lockouts are per company; super-admin names stay unique
-- among super admins; the legacy login without a company refuses an ambiguous name instead of guessing. Idempotent.
do $$
declare s text; o text;
  procedure_patch text[][] := array[
   ['erp_user_save(text,uuid,text,text,text,text,boolean)','exists(select 1 from erp_users where username=lower(trim(_username)))','exists(select 1 from erp_users where username=lower(trim(_username)) and company_id is not distinct from me.company_id and not coalesce(is_super,false) and id is distinct from _id)'],
   ['erp_company_create(text,text,text,text,text,text)','exists(select 1 from erp_users where username=lower(trim(_admin_username)))','exists(select 1 from erp_users where username=lower(trim(_admin_username)) and coalesce(is_super,false))'],
   ['erp_super_bootstrap(text,text)','exists(select 1 from erp_users where username=lower(trim(_username)))','exists(select 1 from erp_users where username=lower(trim(_username)) and coalesce(is_super,false))'],
   ['erp_super_user_save(text,uuid,text,text,text,boolean)','exists(select 1 from erp_users where username=un)','exists(select 1 from erp_users where username=un and coalesce(is_super,false))'],
   ['erp_srv_import(text,uuid,text,jsonb)','delete from erp_users where username=ur.username and id<>ur.id','delete from erp_users where username=ur.username and id<>ur.id and company_id is not distinct from ur.company_id'],
   ['erp_login2(text,text,uuid)','select * into u from erp_users where username=un and active=true;','select * into u from erp_users where username=un and active=true and company_id=_company and not coalesce(is_super,false);'],
   ['erp_login_otp(text,text,uuid,text)','select * into u from erp_users where username=un and active=true;','select * into u from erp_users where username=un and active=true and company_id=_company and not coalesce(is_super,false);'],
   ['erp_login(text,text)','select * into u from erp_users where username=un and active=true;','select * into u from erp_users where username=un and active=true and not coalesce(is_super,false) and (select count(*) from erp_users x where x.username=un and x.active and not coalesce(x.is_super,false))=1;']];
  i int;
begin
  for i in 1..array_length(procedure_patch,1) loop
    begin
      s := pg_get_functiondef(procedure_patch[i][1]::regprocedure);
      if position(procedure_patch[i][3] in s)>0 then continue; end if;
      if position(procedure_patch[i][2] in s)=0 then raise notice 'IM: pattern not found in %', procedure_patch[i][1]; continue; end if;
      execute replace(s,procedure_patch[i][2],procedure_patch[i][3]);
    exception when undefined_function then raise notice 'IM: % not on this server', procedure_patch[i][1];
    end;
  end loop;
  -- per-company lockout key for company logins
  foreach o in array array['erp_login2(text,text,uuid)','erp_login_otp(text,text,uuid,text)'] loop
    begin
      s := pg_get_functiondef(o::regprocedure);
      if position('lk text' in s)=0 then
        s := replace(s,'g text;','g text; lk text := lower(trim(coalesce(_username,'''')))||''@''||coalesce(_company::text,'''');');
        s := replace(s,'erp_login_guard(un)','erp_login_guard(lk)');
        s := replace(s,'erp_login_failed(un)','erp_login_failed(lk)');
        s := replace(s,'delete from erp_login_fails where username=un;','delete from erp_login_fails where username in (un,lk);');
        execute s;
      end if;
    exception when undefined_function then null;
    end;
  end loop;
  -- the constraint itself
  if exists(select 1 from pg_constraint where conrelid='erp_users'::regclass and conname='erp_users_username_key') then
    alter table erp_users drop constraint erp_users_username_key;
  end if;
  if not exists(select 1 from pg_indexes where tablename='erp_users' and indexname='erp_users_co_uname') then
    create unique index erp_users_co_uname on erp_users(coalesce(company_id,'00000000-0000-0000-0000-000000000000'::uuid),username);
  end if;
  if not exists(select 1 from pg_indexes where tablename='erp_users' and indexname='erp_users_uname_idx') then
    create index erp_users_uname_idx on erp_users(username);
  end if;
end $$;
