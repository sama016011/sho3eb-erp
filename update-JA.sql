-- ===== JA: 💬 WhatsApp outbox on the company server + store password reset by WhatsApp + order received message
--       🔐 device lock after repeated wrong passwords (unlocked by the general manager). Safe to re-run =====
create table if not exists erp_wa_outbox(id bigserial primary key, company_id uuid not null, to_phone text not null, body text not null, kind text,
  created_at timestamptz not null default now(), taken_at timestamptz, sent_at timestamptz, tries int not null default 0, err text);
alter table erp_wa_outbox enable row level security;
revoke all on erp_wa_outbox from anon, authenticated;
create index if not exists erp_wa_outbox_pending on erp_wa_outbox(id) where sent_at is null;

-- international number for WhatsApp from a local mobile (Saudi 05…, UAE 05…, Egypt 01…) by the customer / company country
create or replace function erp_wa_intl(_m text,_cc text) returns text language sql immutable as $$
  select case
    when x like '00%' then substr(x,3)
    when (x like '9665%' or x like '9715%' or x like '201%') then x
    when x ~ '^05[0-9]{8}$' then (case when upper(coalesce(_cc,''))='AE' then '971' else '966' end)||substr(x,2)
    when x ~ '^5[0-9]{8}$' then (case when upper(coalesce(_cc,''))='AE' then '971' else '966' end)||x
    when x ~ '^01[0-9]{9}$' then '20'||substr(x,2)
    else x end
  from (select regexp_replace(coalesce(_m,''),'[^0-9]','','g') x) t $$;

create or replace function erp_co_basecc(_company uuid) returns text language sql stable security definer as $$
  select coalesce((select x->>'code' from erp_docs d, jsonb_array_elements(case when jsonb_typeof(d.data->'v')='array' then d.data->'v' else '[]'::jsonb end) x
    where d.company_id=_company and d.collection='kv' and d.id='countries' and (x->>'base')='true' limit 1),'SA') $$;

create or replace function erp_wa_queue(_company uuid,_to text,_body text,_kind text) returns void language sql security definer as $$
  insert into erp_wa_outbox(company_id,to_phone,body,kind) values(_company,_to,left(_body,4000),_kind) $$;
revoke execute on function erp_wa_queue(uuid,text,text,text) from public, anon, authenticated;

-- store customers: forgot password → complex one-time code (XXXX-XXXX, 15 min, 5 tries) sent by WhatsApp from the company number
create or replace function erp_site_forgot_wa(_company uuid,_mobile text) returns json language plpgsql security definer as $$
declare m text := erp_site_norm(_mobile); u jsonb; code text := ''; k text; n int; cn text; cfg jsonb; al text := 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'; b bytea; i int;
begin
  if erp_site_ok(_company,null) is null then raise exception 'SITE_CLOSED'; end if;
  cfg := coalesce((select data->'v' from erp_docs where company_id=_company and collection='kv' and id='pwreset'),'{}'::jsonb);
  if coalesce(cfg->>'siteWa','false')<>'true' then return json_build_object('error','FP_CH_OFF'); end if;
  k := 'sitefpwa:'||_company::text||':'||m;
  select count(*) into n from erp_login_fails where username=k and at > now()-interval '1 hour'; if n >= 3 then return json_build_object('error','FP_LIMIT'); end if;
  insert into erp_login_fails(username,ip) values(k,erp_req_ip());
  u := erp_site_doc(_company,'webcust',m);
  if u is null then return json_build_object('ok',true,'masked','••••••'||right(m,3)); end if; -- do not reveal whether the number is registered
  b := gen_random_bytes(8);
  for i in 0..7 loop code := code || substr(al, (get_byte(b,i) % length(al))+1, 1); if i=3 then code := code||'-'; end if; end loop;
  perform erp_site_put(_company,'webcust',m,u||jsonb_build_object('fpHash',crypt(code,gen_salt('bf')),'fpExp',extract(epoch from now()+interval '15 minutes')*1000,'fpTries',0));
  select name into cn from erp_companies where id=_company;
  perform erp_wa_queue(_company, erp_wa_intl(m, coalesce(u->>'cc', erp_co_basecc(_company))),
    '🔐 '||coalesce(cn,'')||E'\nرمز استعادة كلمة المرور: *'||code||E'*\nصالح 15 دقيقة ولمرة واحدة. لا تشاركه مع أي شخص — لن نطلبه منك أبدًا.', 'site_fp');
  return json_build_object('ok',true,'masked','••••••'||right(m,3));
end $$;
grant execute on function erp_site_forgot_wa(uuid,text) to anon, authenticated;

-- store: "order received" message to the customer right after ordering (once per order, only for orders placed in the last 15 minutes)
create or replace function erp_site_order_wa(_company uuid,_no text) returns json language plpgsql security definer as $$
declare o jsonb; cn text; cfg jsonb; cur text;
begin
  cfg := coalesce((select data->'v' from erp_docs where company_id=_company and collection='kv' and id='wanotify'),'{}'::jsonb);
  if coalesce(cfg->>'siteOrder','false')<>'true' then return json_build_object('ok',false,'err','OFF'); end if;
  select data into o from erp_docs where company_id=_company and collection='weborder' and id=_no;
  if o is null or coalesce(o->>'waSent','')<>'' or coalesce((o->>'at')::numeric,0) < extract(epoch from now()-interval '15 minutes')*1000 then return json_build_object('ok',false); end if;
  update erp_docs set data = data||jsonb_build_object('waSent',extract(epoch from now())*1000) where company_id=_company and collection='weborder' and id=_no;
  select name into cn from erp_companies where id=_company; cur := coalesce(o->>'cur','');
  perform erp_wa_queue(_company, erp_wa_intl(coalesce(o->>'mobile',o->>'cust',''), coalesce(o->>'cc', erp_co_basecc(_company))),
    coalesce(cn,'')||E'\nعميلنا العزيز '||coalesce(o->>'name','')||E'\n✅ تم استلام طلبكم رقم '||_no||E'\nالإجمالي: '||coalesce(o->>'total','')||' '||cur||E'\nسنبلغكم بكل تحديث على حالة الطلب. شكرًا لتسوقكم معنا', 'site_order');
  return json_build_object('ok',true);
end $$;
grant execute on function erp_site_order_wa(uuid,text) to anon, authenticated;

-- the WhatsApp gateway on this server takes queued messages with its own secret (written by the server runner)
create or replace function erp_wa_outbox_take(_secret text,_limit int default 10) returns json language plpgsql security definer as $$
declare r json;
begin
  if coalesce(_secret,'')='' or length(_secret)<16 or not exists(select 1 from erp_srv_cfg where k='wa_secret' and v=_secret) then raise exception 'BAD_SECRET'; end if;
  with x as (select id from erp_wa_outbox where sent_at is null and tries<3 and created_at>now()-interval '30 minutes' and (taken_at is null or taken_at<now()-interval '2 minutes')
             order by id limit greatest(1,least(coalesce(_limit,10),50)) for update skip locked),
       u as (update erp_wa_outbox o set taken_at=now(), tries=o.tries+1 from x where o.id=x.id returning o.id,o.company_id,o.to_phone,o.body)
  select coalesce(json_agg(json_build_object('id',u.id,'to_phone',u.to_phone,'body',u.body,'link',c.link)),'[]'::json) into r from u left join erp_companies c on c.id=u.company_id;
  return r;
end $$;
create or replace function erp_wa_outbox_done(_secret text,_id bigint,_ok boolean,_err text) returns json language plpgsql security definer as $$
begin
  if coalesce(_secret,'')='' or length(_secret)<16 or not exists(select 1 from erp_srv_cfg where k='wa_secret' and v=_secret) then raise exception 'BAD_SECRET'; end if;
  update erp_wa_outbox set sent_at=case when _ok then now() else null end, err=case when _ok then null else left(_err,300) end where id=_id;
  if random()<0.01 then delete from erp_wa_outbox where created_at<now()-interval '30 days'; end if;
  return json_build_object('ok',true);
end $$;
grant execute on function erp_wa_outbox_take(text,int) to anon, authenticated;
grant execute on function erp_wa_outbox_done(text,bigint,boolean,text) to anon, authenticated;

-- company: recent WhatsApp outbox (status only, no codes)
create or replace function erp_wa_outbox_list(_token text) returns json language plpgsql security definer stable as $$
declare me erp_users;
begin
  me := erp_auth(_token); if me.role not in ('owner','manager') then raise exception 'FORBIDDEN'; end if;
  return coalesce((select json_agg(json_build_object('id',id,'to',left(to_phone,4)||'••••'||right(to_phone,3),'kind',kind,'at',created_at,'sent',sent_at,'tries',tries,'err',err) order by id desc)
    from (select * from erp_wa_outbox where company_id=me.company_id order by id desc limit 50) t),'[]'::json);
end $$;
grant execute on function erp_wa_outbox_list(text) to anon, authenticated;

create or replace function erp_pwreset_opts(_company uuid) returns json language plpgsql security definer stable as $$
declare c jsonb := coalesce((select data->'v' from erp_docs where company_id=_company and collection='kv' and id='pwreset'),'{}'::jsonb);
begin
  return json_build_object('email',coalesce(c->>'email','true')<>'false','sms',coalesce(c->>'sms','false')='true','siteSms',coalesce(c->>'siteSms','false')='true','siteWa',coalesce(c->>'siteWa','false')='true');
end $$;

-- ===== 🔐 device lock: after N wrong passwords on a device, that device cannot sign in to the company until the general manager unlocks it
create table if not exists erp_dev_lock(company_id uuid not null, dev text not null, fails int not null default 0, locked boolean not null default false,
  locked_at timestamptz, last_at timestamptz, ua text, last_user text, ip text, unlocked_by text, unlocked_at timestamptz, primary key(company_id,dev));
alter table erp_dev_lock enable row level security;
revoke all on erp_dev_lock from anon, authenticated;
create or replace function erp_devlock_cfg(_company uuid) returns jsonb language sql stable security definer as $$
  select coalesce((select data->'v' from erp_docs where company_id=_company and collection='kv' and id='devlockcfg'),'{"on":true,"max":5}'::jsonb) $$;
create or replace function erp_dev_note(_company uuid,_dev text,_user text,_ua text,_ok boolean) returns int language plpgsql security definer as $$
declare cfg jsonb := erp_devlock_cfg(_company); mx int; f int;
begin
  if coalesce(cfg->>'on','false')<>'true' or coalesce(_dev,'')='' or length(_dev)<16 then return 0; end if;
  if _ok then update erp_dev_lock set fails=0 where company_id=_company and dev=_dev and not locked; return 0; end if;
  mx := greatest(1,coalesce((cfg->>'max')::int,5));
  insert into erp_dev_lock as d(company_id,dev,fails,last_at,ua,last_user,ip) values(_company,_dev,1,now(),left(_ua,200),left(lower(coalesce(_user,'')),80),erp_req_ip())
    on conflict(company_id,dev) do update set fails=d.fails+1,last_at=now(),ua=excluded.ua,last_user=excluded.last_user,ip=excluded.ip returning fails into f;
  if f >= mx then update erp_dev_lock set locked=true, locked_at=now() where company_id=_company and dev=_dev and not locked; return -1; end if;
  return mx-f;
end $$;
revoke execute on function erp_dev_note(uuid,text,text,text,boolean) from public, anon, authenticated;
create or replace function erp_dev_locked(_company uuid,_dev text) returns boolean language sql stable security definer as $$
  select coalesce(erp_devlock_cfg(_company)->>'on','false')='true' and exists(select 1 from erp_dev_lock where company_id=_company and dev=_dev and locked) $$;
create or replace function erp_login3(_username text,_password text,_company uuid,_dev text,_ua text) returns json language plpgsql security definer as $$
declare r json; e text; left_ int;
begin
  if erp_dev_locked(_company,_dev) then return json_build_object('error','DEVICE_LOCKED:'||left(coalesce(_dev,''),6)); end if;
  r := erp_login2(_username,_password,_company); e := coalesce(r->>'error','');
  if e like 'BAD_CREDENTIALS%' then left_ := erp_dev_note(_company,_dev,_username,_ua,false);
    if left_ = -1 then return json_build_object('error','DEVICE_LOCKED:'||left(coalesce(_dev,''),6)); end if;
    if left_ > 0 then return (r::jsonb||jsonb_build_object('devLeft',left_))::json; end if;
  elsif e='' and r->>'token' is not null then perform erp_dev_note(_company,_dev,_username,_ua,true); end if;
  return r;
end $$;
create or replace function erp_login_otp3(_username text,_password text,_company uuid,_otp text,_dev text,_ua text) returns json language plpgsql security definer as $$
declare r json; e text; left_ int;
begin
  if erp_dev_locked(_company,_dev) then return json_build_object('error','DEVICE_LOCKED:'||left(coalesce(_dev,''),6)); end if;
  r := erp_login_otp(_username,_password,_company,_otp); e := coalesce(r->>'error','');
  if e like 'BAD_CREDENTIALS%' or e like 'BAD_OTP%' then left_ := erp_dev_note(_company,_dev,_username,_ua,false);
    if left_ = -1 then return json_build_object('error','DEVICE_LOCKED:'||left(coalesce(_dev,''),6)); end if;
  elsif e='' and r->>'token' is not null then perform erp_dev_note(_company,_dev,_username,_ua,true); end if;
  return r;
end $$;
grant execute on function erp_login3(text,text,uuid,text,text) to anon, authenticated;
grant execute on function erp_login_otp3(text,text,uuid,text,text,text) to anon, authenticated;
create or replace function erp_dev_list(_token text) returns json language plpgsql security definer stable as $$
declare me erp_users;
begin
  me := erp_auth(_token); if me.role not in ('owner','manager') then raise exception 'FORBIDDEN'; end if;
  return coalesce((select json_agg(json_build_object('dev',left(dev,6),'key',md5(dev),'fails',fails,'locked',locked,'locked_at',locked_at,'last_at',last_at,'ua',ua,'user',last_user,'ip',ip,'unlocked_by',unlocked_by,'unlocked_at',unlocked_at) order by locked desc, last_at desc)
    from erp_dev_lock where company_id=me.company_id and (locked or fails>0 or unlocked_at>now()-interval '30 days')),'[]'::json);
end $$;
create or replace function erp_dev_unlock(_token text,_key text) returns json language plpgsql security definer as $$
declare me erp_users; n int;
begin
  me := erp_auth(_token); if me.role not in ('owner','manager') then raise exception 'FORBIDDEN'; end if;
  update erp_dev_lock set locked=false, fails=0, unlocked_by=coalesce(me.name,me.username), unlocked_at=now() where company_id=me.company_id and md5(dev)=_key;
  get diagnostics n = row_count; return json_build_object('ok',n>0);
end $$;
grant execute on function erp_dev_list(text) to anon, authenticated;
grant execute on function erp_dev_unlock(text,text) to anon, authenticated;
