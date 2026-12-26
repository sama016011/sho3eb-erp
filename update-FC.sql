
-- ===== FC: password reset by e-mail / SMS for program users and shop customers + public-site load protection (cache, stampede guard, time limits) =====
alter table erp_users add column if not exists fp_hash text;
alter table erp_users add column if not exists fp_exp timestamptz;
alter table erp_users add column if not exists fp_tries int not null default 0;
create index if not exists erp_login_fails_ua on erp_login_fails(username, at);

-- which reset channels the company allows (shown on the login screen before signing in)
create or replace function erp_pwreset_opts(_company uuid) returns json language plpgsql security definer stable as $$
declare c jsonb := coalesce((select data->'v' from erp_docs where company_id=_company and collection='kv' and id='pwreset'),'{}'::jsonb);
begin
  return json_build_object('email',coalesce(c->>'email','true')<>'false','sms',coalesce(c->>'sms','false')='true','siteSms',coalesce(c->>'siteSms','false')='true');
end $$;
grant execute on function erp_pwreset_opts(uuid) to anon, authenticated;

create or replace function erp_user_forgot(_company uuid,_username text,_ch text default 'email') returns json language plpgsql security definer as $$
declare un text := lower(trim(coalesce(_username,''))); u erp_users; s jsonb; cfg jsonb; dest text; code text; n int; cn text; ch text := case when _ch='sms' then 'sms' else 'email' end;
  pub text := $PUB$
-----BEGIN PGP PUBLIC KEY BLOCK-----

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
=Pqsj
-----END PGP PUBLIC KEY BLOCK-----
$PUB$;
begin
  if un='' then return json_build_object('error','FP_NOUSER'); end if;
  select count(*) into n from erp_login_fails where username='ufp:'||un and at > now()-interval '1 hour'; if n >= 4 then return json_build_object('error','FP_LIMIT'); end if;
  select count(*) into n from erp_login_fails where username like 'ufp:%' and ip=erp_req_ip() and at > now()-interval '1 hour'; if n >= 15 then return json_build_object('error','FP_LIMIT'); end if;
  insert into erp_login_fails(username,ip) values('ufp:'||un,erp_req_ip());
  cfg := coalesce((select data->'v' from erp_docs where company_id=_company and collection='kv' and id='pwreset'),'{}'::jsonb);
  if (ch='sms' and coalesce(cfg->>'sms','false')<>'true') or (ch='email' and coalesce(cfg->>'email','true')='false') then return json_build_object('error','FP_CH_OFF'); end if;
  select * into u from erp_users where username=un and active=true and company_id=_company and not coalesce(is_super,false);
  if u.id is null then return json_build_object('error','FP_NOCONTACT'); end if;
  s := (select data from erp_docs where company_id=_company and collection='staff' and id=un);
  if ch='email' then dest := lower(trim(coalesce(s->>'email','')));
    if dest !~ '^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$' then return json_build_object('error','FP_NOCONTACT'); end if;
  else dest := regexp_replace(translate(coalesce(s->>'phone',''),'٠١٢٣٤٥٦٧٨٩','0123456789'),'\D','','g');
    if length(dest) < 9 then return json_build_object('error','FP_NOCONTACT'); end if; end if;
  code := lpad((((('x'||encode(gen_random_bytes(4),'hex'))::bit(32)::bigint) % 1000000))::text,6,'0');
  update erp_users set fp_hash=crypt(code,gen_salt('bf')), fp_exp=now()+interval '15 minutes', fp_tries=0 where id=u.id;
  select name into cn from erp_companies where id=_company;
  return json_build_object('ch',ch,'masked',case when ch='email' then regexp_replace(dest,'^(.)[^@]*@(.)[^.]*(\..*)$','\1***@\2***\3') else '••••••'||right(dest,3) end,
    'box',encode(pgp_pub_encrypt(json_build_object('ch',ch,'to',dest,'code',code,'co',coalesce(cn,''),'user',un,'kind','user','ts',floor(extract(epoch from now())))::text, dearmor(pub)),'base64'));
end $$;
create or replace function erp_user_reset(_company uuid,_username text,_code text,_pass text) returns json language plpgsql security definer as $$
declare un text := lower(trim(coalesce(_username,''))); u erp_users; cd text := regexp_replace(translate(coalesce(_code,''),'٠١٢٣٤٥٦٧٨٩','0123456789'),'\D','','g');
begin
  if length(coalesce(_pass,'')) < 6 then return json_build_object('error','PASS_SHORT'); end if;
  select * into u from erp_users where username=un and active=true and company_id=_company and not coalesce(is_super,false);
  if u.id is null or u.fp_hash is null or u.fp_exp < now() then return json_build_object('error','FP_EXPIRED'); end if;
  if coalesce(u.fp_tries,0) >= 5 then return json_build_object('error','FP_TRIES'); end if;
  if u.fp_hash <> crypt(cd,u.fp_hash) then update erp_users set fp_tries=coalesce(fp_tries,0)+1 where id=u.id; return json_build_object('error','FP_WRONG:'||(4-coalesce(u.fp_tries,0))); end if;
  update erp_users set pass_hash=crypt(_pass,gen_salt('bf')), fp_hash=null, fp_exp=null, fp_tries=0, frozen_at=null where id=u.id;
  delete from erp_login_fails where username=un;
  delete from erp_sessions where user_id=u.id;
  return json_build_object('ok',true);
end $$;
grant execute on function erp_user_forgot(uuid,text,text) to anon, authenticated;
grant execute on function erp_user_reset(uuid,text,text,text) to anon, authenticated;

-- shop customers: code by SMS to the registered mobile (when the company enables it); reset uses erp_site_reset
create or replace function erp_site_forgot_sms(_company uuid,_mobile text) returns json language plpgsql security definer as $$
declare m text := erp_site_norm(_mobile); u jsonb; code text; k text; n int; cn text; cfg jsonb;
  pub text := $PUB$
-----BEGIN PGP PUBLIC KEY BLOCK-----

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
=Pqsj
-----END PGP PUBLIC KEY BLOCK-----
$PUB$;
begin
  if erp_site_ok(_company,null) is null then raise exception 'SITE_CLOSED'; end if;
  cfg := coalesce((select data->'v' from erp_docs where company_id=_company and collection='kv' and id='pwreset'),'{}'::jsonb);
  if coalesce(cfg->>'siteSms','false')<>'true' then return json_build_object('error','FP_CH_OFF'); end if;
  k := 'sitefp:'||_company::text||':'||m;
  select count(*) into n from erp_login_fails where username=k and at > now()-interval '1 hour'; if n >= 3 then return json_build_object('error','FP_LIMIT'); end if;
  insert into erp_login_fails(username,ip) values(k,erp_req_ip());
  u := erp_site_doc(_company,'webcust',m); if u is null then return json_build_object('error','FP_NOUSER'); end if;
  code := lpad((((('x'||encode(gen_random_bytes(4),'hex'))::bit(32)::bigint) % 1000000))::text,6,'0');
  perform erp_site_put(_company,'webcust',m,u||jsonb_build_object('fpHash',crypt(code,gen_salt('bf')),'fpExp',extract(epoch from now()+interval '15 minutes')*1000,'fpTries',0));
  select name into cn from erp_companies where id=_company;
  return json_build_object('masked','••••••'||right(m,3),'box',encode(pgp_pub_encrypt(json_build_object('ch','sms','to',m,'code',code,'co',coalesce(cn,''),'kind','site','ts',floor(extract(epoch from now())))::text, dearmor(pub)),'base64'));
end $$;
grant execute on function erp_site_forgot_sms(uuid,text) to anon, authenticated;

-- public site load protection: shared 60-second cache of the anonymous home payload & catalogue pages, one rebuild at a time (others get the last copy)
create unlogged table if not exists erp_site_cache(company_id uuid not null, k text not null, v json, at timestamptz not null default now(), primary key(company_id,k));
alter table erp_site_cache enable row level security; revoke all on erp_site_cache from anon, authenticated;
create or replace function erp_site_cached(_company uuid,_k text,_ttl int,_fn text,_p jsonb) returns json language plpgsql security definer as $$
declare r record; res json;
begin
  select c.v as val, c.at as at into r from erp_site_cache c where c.company_id=_company and c.k=_k;
  if r.val is not null and r.at > now() - make_interval(secs => _ttl) then return r.val; end if;
  if r.val is not null and not pg_try_advisory_xact_lock(hashtext(_company::text||_k)) then return r.val; end if;
  if _fn='get2' then res := erp_site_get2(_company,null); else res := erp_site_list(_company,_p,null); end if;
  insert into erp_site_cache as c(company_id,k,v,at) values(_company,_k,res,now()) on conflict(company_id,k) do update set v=excluded.v, at=excluded.at;
  if random() < 0.005 then delete from erp_site_cache where at < now()-interval '2 hours'; end if;
  return res;
end $$;
create or replace function erp_site_get2c(_company uuid) returns json language sql security definer as $$ select erp_site_cached(_company,'get2',60,'get2',null) $$;
create or replace function erp_site_listc(_company uuid,_p jsonb) returns json language sql security definer as $$ select erp_site_cached(_company,'l:'||md5(coalesce(_p,'{}'::jsonb)::text),45,'list',_p) $$;
create or replace function erp_site_cache_clear(_token text) returns json language plpgsql security definer as $$
declare me erp_users; begin me := erp_auth(_token); delete from erp_site_cache where company_id=me.company_id; return json_build_object('ok',true); end $$;
grant execute on function erp_site_get2c(uuid) to anon, authenticated;
grant execute on function erp_site_listc(uuid,jsonb) to anon, authenticated;
grant execute on function erp_site_cache_clear(text) to authenticated, anon;
revoke execute on function erp_site_cached(uuid,text,int,text,jsonb) from public, anon, authenticated;
-- time limits so a traffic spike can never pile up endless queries
do $$ begin
  begin alter function erp_site_get2c(uuid) set statement_timeout = '12s'; exception when others then null; end;
  begin alter function erp_site_listc(uuid,jsonb) set statement_timeout = '12s'; exception when others then null; end;
  begin alter function erp_site_list(uuid,jsonb,text) set statement_timeout = '15s'; exception when others then null; end;
  begin alter function erp_site_track(uuid,jsonb) set statement_timeout = '5s'; exception when others then null; end;
end $$;
select 'fc_server_ok' as status;
