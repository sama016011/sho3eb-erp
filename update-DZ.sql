-- ===== DZ: security hardening — configurable lockout (staff freeze / super & store temporary), frozen users list + unfreeze,
-- ===== store login lockout, store password reset by e-mail code (encrypted relay), store price & qty guards, mass-delete guard
create or replace function erp_sec_cfg() returns jsonb language sql stable security definer as $$
  select '{"maxFails":3,"freeze":true,"lockMin":30,"superMaxFails":3,"superLockMin":30,"siteMaxFails":5,"siteLockMin":30,"ipMax":30,"delMax":500}'::jsonb
         || coalesce((select v from erp_platform where k='security'),'{}'::jsonb) $$;
revoke execute on function erp_sec_cfg() from public, anon, authenticated;
create or replace function erp_sec_clean(_c jsonb) returns jsonb language plpgsql immutable as $$
declare o jsonb := '{}'::jsonb; k text;
begin
  foreach k in array array['maxFails','lockMin','superMaxFails','superLockMin','siteMaxFails','siteLockMin','ipMax','delMax'] loop
    if _c ? k then o := o || jsonb_build_object(k, greatest(1, least(100000, coalesce(nullif(_c->>k,'')::int,1)))); end if;
  end loop;
  if _c ? 'freeze' then o := o || jsonb_build_object('freeze', coalesce((_c->>'freeze')::boolean,true)); end if;
  return o;
end $$;
create or replace function erp_sec_cfg_get(_token text) returns json language plpgsql security definer as $$
declare me erp_users; begin me := erp_auth_super(_token); return erp_sec_cfg()::json; end $$;
create or replace function erp_sec_cfg_set(_token text,_cfg jsonb) returns json language plpgsql security definer as $$
declare me erp_users; v jsonb;
begin me := erp_auth_super(_token); v := erp_sec_clean(coalesce(_cfg,'{}'::jsonb));
  insert into erp_platform(k,v) values('security',v) on conflict(k) do update set v=excluded.v; return erp_sec_cfg()::json; end $$;
create or replace function erp_sec_push(_secret text,_cfg jsonb) returns json language plpgsql security definer as $$
declare v jsonb;
begin perform erp_srv_ok(_secret); v := erp_sec_clean(coalesce(_cfg,'{}'::jsonb));
  insert into erp_platform(k,v) values('security',v) on conflict(k) do update set v=excluded.v; return json_build_object('ok',true); end $$;
grant execute on function erp_sec_cfg_get(text) to anon, authenticated;
grant execute on function erp_sec_cfg_set(text,jsonb) to anon, authenticated;
grant execute on function erp_sec_push(text,jsonb) to anon, authenticated;

alter table erp_users add column if not exists frozen_at timestamptz;
alter table erp_users add column if not exists frozen_ip text;
alter table erp_users add column if not exists frozen_n int;

create or replace function erp_login_guard(_u text) returns text language plpgsql security definer as $$
declare c jsonb := erp_sec_cfg(); n int; first_at timestamptz; _ip text := erp_req_ip(); m int; sup boolean := _u like 'super:%'; mx int; lm int;
begin
  delete from erp_login_fails f where f.at < now() - interval '2 days';
  if not sup and exists(select 1 from erp_users where username=_u and frozen_at is not null and not is_super) then return 'FROZEN'; end if;
  mx := greatest(1, coalesce(((case when sup then c->>'superMaxFails' else c->>'maxFails' end))::int,3));
  lm := greatest(1, coalesce(((case when sup then c->>'superLockMin' else c->>'lockMin' end))::int,30));
  select count(*), min(f.at) into n, first_at from erp_login_fails f where f.username=_u and f.at > now() - make_interval(mins=>lm);
  if n >= mx then m := greatest(1, ceil(extract(epoch from (first_at + make_interval(mins=>lm) - now()))/60)::int); return 'LOCKED:'||m; end if;
  if _ip<>'' then
    select count(*), min(f.at) into n, first_at from erp_login_fails f where f.ip=_ip and f.at > now() - interval '15 minutes';
    if n >= greatest(5,coalesce((c->>'ipMax')::int,30)) then m := greatest(1, ceil(extract(epoch from (first_at + interval '15 minutes' - now()))/60)::int); return 'LOCKED:'||m; end if;
  end if;
  return null;
end $$;
create or replace function erp_login_failed(_u text) returns int language plpgsql security definer as $$
declare c jsonb := erp_sec_cfg(); n int; sup boolean := _u like 'super:%'; mx int; lm int;
begin
  insert into erp_login_fails(username,ip) values(_u, erp_req_ip());
  mx := greatest(1, coalesce(((case when sup then c->>'superMaxFails' else c->>'maxFails' end))::int,3));
  lm := greatest(1, coalesce(((case when sup then c->>'superLockMin' else c->>'lockMin' end))::int,30));
  select count(*) into n from erp_login_fails f where f.username=_u and f.at > now() - make_interval(mins=>lm);
  if not sup and coalesce((c->>'freeze')::boolean,true) and n >= mx then
    update erp_users set frozen_at=now(), frozen_ip=erp_req_ip(), frozen_n=n where username=_u and not is_super and frozen_at is null;
  end if;
  return greatest(0, mx - n);
end $$;
revoke execute on function erp_login_guard(text) from public, anon, authenticated;
revoke execute on function erp_login_failed(text) from public, anon, authenticated;

create or replace function erp_users_frozen(_token text) returns json language plpgsql security definer as $$
declare me erp_users;
begin me := erp_auth(_token); if me.role not in ('owner','manager') then raise exception 'FORBIDDEN'; end if;
  return coalesce((select json_agg(json_build_object('username',username,'name',name,'role',role,'at',frozen_at,'ip',frozen_ip,'n',frozen_n) order by frozen_at desc)
    from erp_users where company_id=me.company_id and frozen_at is not null),'[]'::json);
end $$;
create or replace function erp_user_unfreeze(_token text,_username text,_newpass text default '') returns json language plpgsql security definer as $$
declare me erp_users; un text := lower(trim(coalesce(_username,''))); np text := coalesce(_newpass,''); k int;
begin me := erp_auth(_token); if me.role not in ('owner','manager') then raise exception 'FORBIDDEN'; end if;
  if np<>'' and length(np)<4 then raise exception 'PASS_SHORT'; end if;
  update erp_users set frozen_at=null, frozen_ip=null, frozen_n=null,
         pass_hash = case when np<>'' then crypt(np,gen_salt('bf')) else pass_hash end
   where company_id=me.company_id and username=un and not is_super;
  get diagnostics k = row_count; if k=0 then raise exception 'NOT_FOUND'; end if;
  delete from erp_login_fails where username=un;
  if np<>'' then insert into erp_staff_pw(company_id,username,pw) values(me.company_id,un,np) on conflict(company_id,username) do update set pw=excluded.pw, at=now(); end if;
  return json_build_object('ok',true);
end $$;
grant execute on function erp_users_frozen(text) to anon, authenticated;
grant execute on function erp_user_unfreeze(text,text,text) to anon, authenticated;

-- store: login lockout (returns an error object so the failed attempt is recorded)
create or replace function erp_site_login(_company uuid,_mobile text,_pass text) returns json language plpgsql security definer as $$
declare m text := erp_site_norm(_mobile); u jsonb; c jsonb := erp_sec_cfg(); k text; n int; first_at timestamptz; mx int; lm int;
begin
  if erp_site_ok(_company,null) is null then raise exception 'SITE_CLOSED'; end if;
  k := 'site:'||_company::text||':'||m; mx := greatest(1,coalesce((c->>'siteMaxFails')::int,5)); lm := greatest(1,coalesce((c->>'siteLockMin')::int,30));
  select count(*), min(at) into n, first_at from erp_login_fails where username=k and at > now()-make_interval(mins=>lm);
  if n >= mx then return json_build_object('error','LOCKED:'||greatest(1,ceil(extract(epoch from (first_at+make_interval(mins=>lm)-now()))/60)::int)); end if;
  u := erp_site_doc(_company,'webcust',m);
  if u is null or u->>'ph' <> crypt(coalesce(_pass,''),u->>'ph') or coalesce(u->>'blocked','')='true' then
    insert into erp_login_fails(username,ip) values(k,erp_req_ip());
    return json_build_object('error','BAD_CREDENTIALS:'||greatest(0,mx-n-1)); end if;
  delete from erp_login_fails where username=k;
  return erp_site_sess(_company,m);
end $$;
grant execute on function erp_site_login(uuid,text,text) to anon, authenticated;

-- store: forgot password — a complex one-time code; the code reaches the main server only encrypted (it e-mails it)
create or replace function erp_site_forgot(_company uuid,_mobile text) returns json language plpgsql security definer as $$
declare m text := erp_site_norm(_mobile); u jsonb; e text; code text; k text; n int; cn text; ln text;
  pub text := $PUB$
-----BEGIN PGP PUBLIC KEY BLOCK-----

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
=Pqsj
-----END PGP PUBLIC KEY BLOCK-----
$PUB$;
begin
  if erp_site_ok(_company,null) is null then raise exception 'SITE_CLOSED'; end if;
  k := 'sitefp:'||_company::text||':'||m;
  select count(*) into n from erp_login_fails where username=k and at > now()-interval '1 hour'; if n >= 3 then return json_build_object('error','FP_LIMIT'); end if;
  insert into erp_login_fails(username,ip) values(k,erp_req_ip());
  u := erp_site_doc(_company,'webcust',m); e := lower(trim(coalesce(u->>'email','')));
  if u is null or e !~ '^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$' then return json_build_object('error','FP_NOEMAIL'); end if;
  code := upper(substr(regexp_replace(encode(gen_random_bytes(16),'base64'),'[^A-Za-z2-9]','','g'),1,4))||'-'||upper(substr(regexp_replace(encode(gen_random_bytes(16),'base64'),'[^A-Za-z2-9]','','g'),1,4));
  code := translate(code,'O0I1L','QZJ7K');
  perform erp_site_put(_company,'webcust',m,u||jsonb_build_object('fpHash',crypt(code,gen_salt('bf')),'fpExp',extract(epoch from now()+interval '15 minutes')*1000,'fpTries',0));
  select name, link into cn, ln from erp_companies where id=_company;
  return json_build_object('masked', regexp_replace(e,'^(.)[^@]*@(.)[^.]*(\..*)$','\1***@\2***\3'),
    'box', encode(pgp_pub_encrypt(json_build_object('to',e,'code',code,'co',coalesce(cn,''),'link',coalesce(ln,''),'ts',floor(extract(epoch from now())))::text, dearmor(pub)),'base64'));
end $$;
create or replace function erp_site_reset(_company uuid,_mobile text,_code text,_pass text) returns json language plpgsql security definer as $$
declare m text := erp_site_norm(_mobile); u jsonb; t int; cd text := upper(regexp_replace(coalesce(_code,''),'\s','','g'));
begin
  if erp_site_ok(_company,null) is null then raise exception 'SITE_CLOSED'; end if;
  if length(coalesce(_pass,''))<6 then return json_build_object('error','PASS_SHORT'); end if;
  u := erp_site_doc(_company,'webcust',m);
  if u is null or coalesce(u->>'fpHash','')='' or coalesce((u->>'fpExp')::numeric,0) < extract(epoch from now())*1000 then return json_build_object('error','FP_EXPIRED'); end if;
  t := coalesce((u->>'fpTries')::int,0); if t >= 5 then return json_build_object('error','FP_TRIES'); end if;
  if position('-' in cd)=0 and length(cd)=8 then cd := left(cd,4)||'-'||right(cd,4); end if;
  if u->>'fpHash' <> crypt(cd,u->>'fpHash') then perform erp_site_put(_company,'webcust',m,u||jsonb_build_object('fpTries',t+1)); return json_build_object('error','FP_WRONG:'||(4-t)); end if;
  perform erp_site_put(_company,'webcust',m,(u - 'fpHash' - 'fpExp' - 'fpTries')||jsonb_build_object('ph',crypt(_pass,gen_salt('bf')),'pwAt',extract(epoch from now())*1000));
  delete from erp_login_fails where username='site:'||_company::text||':'||m;
  return erp_site_sess(_company,m);
end $$;
grant execute on function erp_site_forgot(uuid,text) to anon, authenticated;
grant execute on function erp_site_reset(uuid,text,text,text) to anon, authenticated;

-- main server: decrypt and e-mail the reset code (private key lives only on the main server)
create or replace function erp_mail_relay(_box text) returns json language plpgsql security definer as $$
declare pk text := (select v->>'priv' from erp_platform where k='mailrelay_priv'); j jsonb; to_ text; n int; rid bigint;
begin
  if pk is null then return json_build_object('error','RELAY_OFF'); end if;
  begin j := pgp_pub_decrypt(decode(_box,'base64'),dearmor(pk))::jsonb; exception when others then return json_build_object('error','BAD_BOX'); end;
  if abs(extract(epoch from now()) - coalesce((j->>'ts')::numeric,0)) > 600 then return json_build_object('error','BOX_OLD'); end if;
  to_ := lower(trim(coalesce(j->>'to','')));
  select count(*) into n from erp_login_fails where username='relay:'||to_ and at > now()-interval '1 hour'; if n >= 4 then return json_build_object('error','FP_LIMIT'); end if;
  insert into erp_login_fails(username,ip) values('relay:'||to_, erp_req_ip());
  rid := erp_msg_send('email', erp_msg_norm('email',to_), 'رمز استعادة كلمة المرور: '||coalesce(j->>'code','')||E'\n'||coalesce(j->>'co','')||E'\nصالح لمدة 15 دقيقة لمرة واحدة. إذا لم تطلب ذلك تجاهل الرسالة ولا تشارك الرمز مع أحد.', coalesce(j->>'code',''), 'استعادة كلمة المرور — '||coalesce(j->>'co',''));
  return json_build_object('ok',true);
end $$;
grant execute on function erp_mail_relay(text) to anon, authenticated;

-- store: price & quantity guards (no zero-price buying, whole quantities only, sane limits)
create or replace function erp_site_price(_company uuid,w jsonb,m text,_o jsonb) returns jsonb language plpgsql security definer stable as $$
declare it jsonb; r record; items jsonb := '[]'::jsonb; sub numeric := 0; cp jsonb; disc numeric := 0; fd numeric := 0; fo jsonb; cats jsonb := coalesce(w->'ship'->'freeCats','[]'::jsonb); q numeric; nIt int := 0;
begin
  for it in select * from jsonb_array_elements(coalesce(_o->'items','[]'::jsonb)) loop
    nIt := nIt+1; if nIt > 200 then raise exception 'TOO_MANY_ITEMS'; end if;
    select * into r from erp_site_items(_company,w) i where i.id=it->>'id';
    if r.id is null then raise exception 'ITEM_GONE:%',it->>'id'; end if;
    begin q := coalesce((it->>'q')::numeric,0); exception when others then raise exception 'BAD_QTY'; end;
    if q<=0 then continue; end if;
    if q <> trunc(q) or q > 9999 then raise exception 'BAD_QTY'; end if;
    if coalesce(r.price,0) <= 0 then raise exception 'NO_PRICE:%',r.d->>'name'; end if;
    if coalesce(w->>'backorder','')<>'true' and r.qty < q then raise exception 'NO_STOCK:%',r.d->>'name'; end if;
    items := items || jsonb_build_object('productId',r.id,'name',r.d->>'name','sku',r.d->>'sku','qty',q,'price',r.price,'taxable',coalesce(r.d->>'taxable','true')<>'false','offer',r.offer,
      'freeShip',coalesce(r.d->>'freeShip','')='true' or (coalesce(r.d->>'category','')<>'' and cats ? (r.d->>'category')));
    sub := sub + r.price*q;
  end loop;
  if jsonb_array_length(items)=0 then raise exception 'EMPTY'; end if;
  cp := erp_site_coupon_calc(_company,w,_o->>'coupon',sub,m); if cp is not null then disc := least(sub,greatest(0,(cp->>'disc')::numeric)); end if;
  fo := w->'first';
  if m is not null and coalesce(fo->>'on','')='true' and sub >= coalesce((fo->>'min')::numeric,0) and (cp is null or coalesce(fo->>'combine','')='true')
     and not exists(select 1 from erp_docs where company_id=_company and collection='weborder' and data->>'cust'=m and coalesce(data->>'status','')<>'cancelled') then
    fd := case when fo->>'type'='v' then coalesce((fo->>'value')::numeric,0) else round(sub*coalesce((fo->>'value')::numeric,0)/100,2) end;
    if coalesce((fo->>'cap')::numeric,0)>0 then fd := least(fd,(fo->>'cap')::numeric); end if;
    fd := greatest(0,least(fd,sub-disc)); disc := disc+fd;
  end if;
  return jsonb_build_object('items',items,'sub',sub,'disc',disc,'fd',fd,'cp',cp);
end $$;
revoke execute on function erp_site_price(uuid,jsonb,text,jsonb) from public, anon, authenticated;

-- mass-delete guard: a non-owner deleting hundreds of records in minutes is stopped
create table if not exists erp_del_rate(id bigserial primary key, company_id uuid, username text, at timestamptz not null default now());
alter table erp_del_rate enable row level security;
create index if not exists erp_del_rate_u on erp_del_rate(company_id, username, at);
create or replace function erp_docs_delrate() returns trigger language plpgsql security definer as $$
declare r text := coalesce(current_setting('erp.role', true),''); u text := coalesce(current_setting('erp.user', true),''); n int; mx int;
begin
  if r in ('','owner') or u='' then return OLD; end if;
  insert into erp_del_rate(company_id,username) values(OLD.company_id,u);
  mx := greatest(20, coalesce((erp_sec_cfg()->>'delMax')::int,500));
  select count(*) into n from erp_del_rate where company_id=OLD.company_id and username=u and at > now()-interval '10 minutes';
  if n > mx then raise exception 'RATE_LIMIT_DELETE'; end if;
  if random() < 0.01 then delete from erp_del_rate where at < now()-interval '1 day'; end if;
  return OLD;
end $$;
drop trigger if exists erp_docs_delrate on erp_docs;
create trigger erp_docs_delrate before delete on erp_docs for each row execute function erp_docs_delrate();
-- remote server commands: backup restore-verification and cloud keep-alive switch (main server only; skipped elsewhere)
do $d$ declare f text; begin select pg_get_functiondef(p.oid) into f from pg_proc p where proname='erp_server_cmd_add' limit 1;
  if f is not null and position('verify_backup' in f)=0 and position('''g_reboot''' in f)>0 then
    f := replace(f,'''g_reboot''','''g_reboot'',''verify_backup'',''keepalive_on'',''keepalive_off'''); execute f; end if; end $d$;
select 'dz_security_ok' as status;
