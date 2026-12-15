-- ===== DD: delta lists (fast remote loading), card-payment note, verified customers, company data purge =====
create index if not exists erp_docs_cu_idx on erp_docs(company_id, collection, updated_at);
create or replace function erp_list_delta(_token text,_collection text,_since timestamptz)
returns json language plpgsql security definer stable as $$
declare me erp_users;
begin
  me := erp_auth(_token);
  return json_build_object('n',(select count(*) from erp_docs where company_id=me.company_id and collection=_collection),
    'rows',coalesce((select json_agg(json_build_object('id',id,'data',case when _collection='product' then data - 'img' else data end,'updated_at',updated_at))
      from erp_docs where company_id=me.company_id and collection=_collection and updated_at > coalesce(_since,'-infinity'::timestamptz)),'[]'::json));
end $$;
create or replace function erp_list_ids(_token text,_collection text)
returns json language plpgsql security definer stable as $$
declare me erp_users;
begin
  me := erp_auth(_token);
  return coalesce((select json_agg(id) from erp_docs where company_id=me.company_id and collection=_collection),'[]'::json);
end $$;
grant execute on function erp_list_delta(text,text,timestamptz) to anon, authenticated;
grant execute on function erp_list_ids(text,text) to anon, authenticated;

create or replace function erp_site_paynote(_company uuid,_tok text,_no text,_pid text,_st text) returns json language plpgsql security definer as $$
declare m text := erp_site_auth(_company,_tok); o jsonb := erp_site_doc(_company,'weborder',_no);
begin
  if o is null or coalesce(o->>'cust','')<>m then raise exception 'NOT_FOUND'; end if;
  if coalesce(o->>'status','')<>'pending_pay' then return json_build_object('ok',true,'status',o->>'status'); end if;
  if coalesce(_pid,'')<>'' then
    perform erp_site_put(_company,'weborder',_no,o || jsonb_build_object('payRef',left(_pid,80),'payStatus',left(coalesce(_st,''),20),'payNoteAt',extract(epoch from now())*1000));
  end if;
  return json_build_object('ok',true);
end $$;
grant execute on function erp_site_paynote(uuid,text,text,text,text) to anon, authenticated;

create or replace function erp_site_verified(_company uuid,_tok text,_m boolean,_e boolean) returns json language plpgsql security definer as $$
declare m text := erp_site_auth(_company,_tok); u jsonb := erp_site_doc(_company,'webcust',m);
begin
  if u is null then raise exception 'NOT_FOUND'; end if;
  perform erp_site_put(_company,'webcust',m,u || jsonb_build_object('mobileVerified',coalesce(_m,false),'emailVerified',coalesce(_e,false),'verifiedAt',extract(epoch from now())*1000));
  return json_build_object('ok',true);
end $$;
grant execute on function erp_site_verified(uuid,text,boolean,boolean) to anon, authenticated;

-- حذف بيانات شركة (كليًا أو جزئيًا) — داخلي فقط: يُستدعى من لوحة المشرف العام أو من مشغّل السيرفر
create or replace function erp_purge_data(_cid uuid,_spec jsonb) returns jsonb language plpgsql security definer as $$
declare n int; r jsonb := '{}'::jsonb; cols text[]; types text[]; pt text[];
begin
  if not exists(select 1 from erp_companies where id=_cid) then raise exception 'NO_COMPANY'; end if;
  cols := array(select jsonb_array_elements_text(coalesce(_spec->'cols','[]'::jsonb)));
  types := array(select jsonb_array_elements_text(coalesce(_spec->'types','[]'::jsonb)));
  pt := array(select jsonb_array_elements_text(coalesce(_spec->'ptypes','[]'::jsonb)));
  if coalesce((_spec->>'all')::boolean,false) then
    delete from erp_docs where company_id=_cid and collection not in ('kv','staff','auditlog');
    get diagnostics n = row_count; return jsonb_build_object('all',n);
  end if;
  if coalesce(array_length(types,1),0)>0 then
    delete from erp_docs where company_id=_cid and collection='invoice' and data->>'type' = any(types);
    get diagnostics n = row_count; r := r || jsonb_build_object('invoices',n);
  end if;
  if coalesce(array_length(pt,1),0)>0 then
    delete from erp_docs where company_id=_cid and collection='party' and data->>'type' = any(pt);
    get diagnostics n = row_count; r := r || jsonb_build_object('parties',n);
  end if;
  if coalesce(array_length(cols,1),0)>0 then
    delete from erp_docs where company_id=_cid and collection = any(cols) and collection not in ('kv','staff','auditlog');
    get diagnostics n = row_count; r := r || jsonb_build_object('docs',n);
  end if;
  return r;
end $$;
revoke all on function erp_purge_data(uuid,jsonb) from public, anon, authenticated;

-- DD: protect payment secret + currency settings
create or replace function erp_docs_guard() returns trigger language plpgsql security definer as $$
declare r text := coalesce(current_setting('erp.role', true),''); u text := coalesce(current_setting('erp.user', true),'');
  adm boolean; prot text[] := array['permcfg','flow','unvoidUsers','revertUsers','auditcfg','trial','docDays','iplock','prodflow','purchcfg','posx','expflow','expcats','purchbudget','paysecret','curcfg'];
begin
  adm := r in ('','owner','manager');
  if TG_OP='DELETE' then
    if not adm and (OLD.collection in ('staff','auditlog') or (OLD.collection='kv' and OLD.id=any(prot))) then raise exception 'FORBIDDEN'; end if;
    return OLD;
  end if;
  if NEW.collection='staff' and NEW.data ? 'pw' then
    if coalesce(NEW.data->>'pw','')<>'' and (adm or NEW.id=u) then
      insert into erp_staff_pw(company_id,username,pw) values(NEW.company_id,NEW.id,NEW.data->>'pw')
        on conflict(company_id,username) do update set pw=excluded.pw, at=now();
    end if;
    NEW.data := NEW.data - 'pw';
  end if;
  if not adm then
    if NEW.collection='staff' then
      if NEW.id is distinct from u then raise exception 'FORBIDDEN'; end if;
      -- a user may edit his own profile but never his job / permissions
      NEW.data := (NEW.data - 'job' - 'perms' - 'role')
        || jsonb_strip_nulls(jsonb_build_object('job', case when TG_OP='UPDATE' then OLD.data->'job' end,
                                                'perms', case when TG_OP='UPDATE' then OLD.data->'perms' end,
                                                'role', case when TG_OP='UPDATE' then OLD.data->'role' end));
    elsif NEW.collection='kv' and NEW.id=any(prot) then raise exception 'FORBIDDEN';
    elsif NEW.collection='auditlog' and TG_OP='UPDATE' then raise exception 'FORBIDDEN';
    end if;
  end if;
  return NEW;
end $$;

-- ===== DD (S1 only): message gateway (OTP via WhatsApp / SMS / email), payment probe, super purge =====
create extension if not exists pg_net;
create table if not exists erp_msg_cfg (id int primary key default 1, cfg jsonb not null default '{}'::jsonb, updated_at timestamptz default now());
create table if not exists erp_otp (id uuid primary key default gen_random_uuid(), company text, ch text, dest text, code_hash text, exp timestamptz, tries int not null default 0, ok boolean not null default false, req bigint, created_at timestamptz not null default now());
create index if not exists erp_otp_dest on erp_otp(dest, created_at desc);
create table if not exists erp_pay_probes (id bigint primary key, created_at timestamptz default now());
create table if not exists erp_msg_reqs (id bigint primary key, created_at timestamptz default now());
alter table erp_msg_cfg enable row level security; alter table erp_otp enable row level security; alter table erp_pay_probes enable row level security; alter table erp_msg_reqs enable row level security;
revoke all on erp_msg_cfg, erp_otp, erp_pay_probes, erp_msg_reqs from anon, authenticated;

create or replace function erp_msg_norm(_ch text,_to text) returns text language plpgsql immutable as $$
declare d text;
begin
  if _ch='email' then d := lower(trim(coalesce(_to,''))); if d !~ '^[^\s@]+@[^\s@]+\.[a-z]{2,}$' then raise exception 'OTP_BAD_DEST'; end if; return d; end if;
  d := regexp_replace(translate(coalesce(_to,''),'٠١٢٣٤٥٦٧٨٩','0123456789'),'\D','','g');
  if d ~ '^05\d{8}$' then d := '966'||substr(d,2); elsif d ~ '^5\d{8}$' then d := '966'||d; elsif d ~ '^00' then d := substr(d,3); end if;
  if length(d)<9 or length(d)>15 then raise exception 'OTP_BAD_DEST'; end if;
  return d;
end $$;

create or replace function erp_msg_send(_ch text,_to text,_text text,_code text,_subject text default '') returns bigint language plpgsql security definer as $$
declare c jsonb := coalesce((select cfg from erp_msg_cfg where id=1),'{}'::jsonb); rid bigint; comps jsonb;
begin
  if _ch='wa' then
    if coalesce(c->>'waToken','')='' or coalesce(c->>'waPhoneId','')='' or coalesce(c->>'waTemplate','')='' then raise exception 'OTP_NOCFG'; end if;
    comps := jsonb_build_array(jsonb_build_object('type','body','parameters',jsonb_build_array(jsonb_build_object('type','text','text',_code))));
    if coalesce((c->>'waBtn')::boolean,true) then comps := comps || jsonb_build_array(jsonb_build_object('type','button','sub_type','url','index','0','parameters',jsonb_build_array(jsonb_build_object('type','text','text',_code)))); end if;
    select net.http_post(url := 'https://graph.facebook.com/v20.0/'||(c->>'waPhoneId')||'/messages',
      body := jsonb_build_object('messaging_product','whatsapp','to',_to,'type','template','template',jsonb_build_object('name',c->>'waTemplate','language',jsonb_build_object('code',coalesce(nullif(c->>'waLang',''),'ar')),'components',comps)),
      headers := jsonb_build_object('Content-Type','application/json','Authorization','Bearer '||(c->>'waToken'))) into rid;
  elsif _ch='sms' then
    if coalesce(c->>'smsKey','')='' or coalesce(c->>'smsSender','')='' then raise exception 'OTP_NOCFG'; end if;
    if coalesce(c->>'smsP','msegat')='unifonic' then
      select net.http_post(url := 'https://el.cloud.unifonic.com/rest/SMS/messages',body := '{}'::jsonb,
        params := jsonb_build_object('AppSid',c->>'smsKey','SenderID',c->>'smsSender','Recipient',_to,'Body',_text),headers := jsonb_build_object('Content-Type','application/x-www-form-urlencoded')) into rid;
    else
      select net.http_post(url := 'https://www.msegat.com/gw/sendsms.php',
        body := jsonb_build_object('userName',c->>'smsUser','numbers',_to,'userSender',c->>'smsSender','apiKey',c->>'smsKey','msg',_text),headers := jsonb_build_object('Content-Type','application/json')) into rid;
    end if;
  elsif _ch='email' then
    if coalesce(c->>'mailKey','')='' or coalesce(c->>'mailFrom','')='' then raise exception 'OTP_NOCFG'; end if;
    if coalesce(c->>'mailP','resend')='brevo' then
      select net.http_post(url := 'https://api.brevo.com/v3/smtp/email',
        body := jsonb_build_object('sender',jsonb_build_object('name',coalesce(nullif(c->>'mailName',''),'Sho3eb'),'email',c->>'mailFrom'),'to',jsonb_build_array(jsonb_build_object('email',_to)),'subject',_subject,'htmlContent','<div dir="rtl" style="font-family:Tahoma">'||replace(_text,E'\n','<br>')||'</div>'),
        headers := jsonb_build_object('Content-Type','application/json','api-key',c->>'mailKey','accept','application/json')) into rid;
    else
      select net.http_post(url := 'https://api.resend.com/emails',
        body := jsonb_build_object('from',coalesce(nullif(c->>'mailName',''),'Sho3eb')||' <'||(c->>'mailFrom')||'>','to',jsonb_build_array(_to),'subject',_subject,'html','<div dir="rtl" style="font-family:Tahoma;font-size:16px">'||replace(_text,E'\n','<br>')||'</div>'),
        headers := jsonb_build_object('Content-Type','application/json','Authorization','Bearer '||(c->>'mailKey'))) into rid;
    end if;
  else raise exception 'OTP_BAD_CH'; end if;
  insert into erp_msg_reqs(id) values(rid) on conflict do nothing;
  return rid;
end $$;
revoke all on function erp_msg_send(text,text,text,text,text) from public, anon, authenticated;

create or replace function erp_otp_send(_company text,_ch text,_to text) returns json language plpgsql security definer as $$
declare d text; code text; nid uuid := gen_random_uuid(); nm text; rid bigint;
begin
  if _ch not in ('wa','sms','email') then raise exception 'OTP_BAD_CH'; end if;
  d := erp_msg_norm(_ch,_to);
  select name into nm from erp_companies where link=_company; if nm is null then raise exception 'NO_COMPANY'; end if;
  if exists(select 1 from erp_otp where dest=d and created_at > now()-interval '55 seconds') then raise exception 'OTP_WAIT'; end if;
  if (select count(*) from erp_otp where dest=d and created_at > now()-interval '1 hour') >= 6 then raise exception 'OTP_LIMIT'; end if;
  if (select count(*) from erp_otp where company=_company and created_at > now()-interval '1 hour') >= 300 then raise exception 'OTP_LIMIT'; end if;
  code := lpad((floor(random()*1000000))::int::text,6,'0');
  rid := erp_msg_send(_ch,d,'رمز التحقق الخاص بك: '||code||E'\n'||nm||E'\nصالح لمدة 10 دقائق. لا تشاركه مع أحد.',code,'رمز التحقق — '||nm);
  insert into erp_otp(id,company,ch,dest,code_hash,exp,req) values(nid,_company,_ch,d,md5(code||nid::text||'sho3eb'),now()+interval '10 minutes',rid);
  return json_build_object('id',nid,'ch',_ch);
end $$;
create or replace function erp_otp_check(_id uuid,_code text) returns json language plpgsql security definer as $$
declare o erp_otp;
begin
  select * into o from erp_otp where id=_id; if o.id is null then raise exception 'OTP_EXPIRED'; end if;
  if o.ok then return json_build_object('ok',true); end if;
  if o.exp < now() then raise exception 'OTP_EXPIRED'; end if;
  if o.tries >= 5 then raise exception 'OTP_TRIES'; end if;
  update erp_otp set tries=tries+1 where id=_id;
  if md5(regexp_replace(translate(coalesce(_code,''),'٠١٢٣٤٥٦٧٨٩','0123456789'),'\D','','g')||o.id::text||'sho3eb') <> o.code_hash then return json_build_object('ok',false,'err','OTP_WRONG'); end if;
  update erp_otp set ok=true where id=_id;
  return json_build_object('ok',true);
end $$;
create or replace function erp_msg_status() returns json language sql security definer stable as $$
  select json_build_object('wa',coalesce(c->>'waToken','')<>'' and coalesce(c->>'waTemplate','')<>'','sms',coalesce(c->>'smsKey','')<>'','email',coalesce(c->>'mailKey','')<>'')
  from (select coalesce((select cfg from erp_msg_cfg where id=1),'{}'::jsonb) c) x $$;
create or replace function erp_msg_cfg_get(_token text) returns json language plpgsql security definer as $$
declare me erp_users; c jsonb;
begin me := erp_auth_super(_token); c := coalesce((select cfg from erp_msg_cfg where id=1),'{}'::jsonb); return c::json; end $$;
create or replace function erp_msg_cfg_set(_token text,_cfg jsonb) returns json language plpgsql security definer as $$
declare me erp_users;
begin me := erp_auth_super(_token);
  insert into erp_msg_cfg(id,cfg,updated_at) values(1,coalesce(_cfg,'{}'::jsonb),now()) on conflict(id) do update set cfg=excluded.cfg, updated_at=now();
  return json_build_object('ok',true); end $$;
create or replace function erp_msg_test(_token text,_ch text,_to text) returns bigint language plpgsql security definer as $$
declare me erp_users;
begin me := erp_auth_super(_token); return erp_msg_send(_ch,erp_msg_norm(_ch,_to),'رسالة تجريبية من بوابة الرسائل — رمز: 123456','123456','رسالة تجريبية'); end $$;
create or replace function erp_msg_result(_token text,_id bigint) returns json language plpgsql security definer as $$
declare me erp_users; r record;
begin me := erp_auth_super(_token);
  if not exists(select 1 from erp_msg_reqs where id=_id) then raise exception 'NOT_FOUND'; end if;
  select status_code, left(coalesce(content,error_msg,''),600) body into r from net._http_response where id=_id;
  if r is null then return null; end if; return json_build_object('status',r.status_code,'body',r.body); end $$;
-- التحقق من دفعة في بوابة ميسّر (المفتاح السري يُمرَّر في كل طلب ولا يُخزَّن)
create or replace function erp_pay_probe(_provider text,_secret text,_pid text) returns bigint language plpgsql security definer as $$
declare rid bigint;
begin
  if _provider<>'moyasar' then raise exception 'BAD_PROVIDER'; end if;
  if coalesce(_pid,'') !~ '^[A-Za-z0-9_-]{6,80}$' or coalesce(_secret,'') !~ '^sk_' then raise exception 'BAD_INPUT'; end if;
  select net.http_get(url := 'https://api.moyasar.com/v1/payments/'||_pid,headers := jsonb_build_object('Authorization','Basic '||replace(encode(convert_to(_secret||':','utf8'),'base64'),E'\n',''))) into rid;
  insert into erp_pay_probes(id) values(rid);
  return rid;
end $$;
create or replace function erp_pay_probe_get(_id bigint) returns json language plpgsql security definer as $$
declare r record;
begin
  if not exists(select 1 from erp_pay_probes where id=_id and created_at > now()-interval '15 minutes') then raise exception 'NOT_FOUND'; end if;
  select status_code, content into r from net._http_response where id=_id;
  if r is null then return null; end if;
  return json_build_object('status',r.status_code,'body',r.content);
end $$;
create or replace function erp_super_purge(_token text,_cid uuid,_spec jsonb,_confirm text) returns json language plpgsql security definer as $$
declare me erp_users; c erp_companies; r jsonb; nid bigint;
begin
  me := erp_auth_super(_token);
  select * into c from erp_companies where id=_cid; if c.id is null then raise exception 'NO_COMPANY'; end if;
  if coalesce(_confirm,'')<>coalesce(c.link,'') then raise exception 'CONFIRM_MISMATCH'; end if;
  if coalesce(c.server_code,'S1') in ('S1','') then r := erp_purge_data(_cid,_spec); return json_build_object('ok',true,'counts',r); end if;
  insert into erp_server_cmds(code,cmd,args,by_user) values(c.server_code,'purge',jsonb_build_object('company',_cid,'spec',_spec),me.username) returning id into nid;
  return json_build_object('ok',true,'queued',true,'server',c.server_code,'cmd',nid);
end $$;
grant execute on function erp_otp_send(text,text,text) to anon, authenticated;
grant execute on function erp_otp_check(uuid,text) to anon, authenticated;
grant execute on function erp_msg_status() to anon, authenticated;
grant execute on function erp_msg_cfg_get(text) to anon, authenticated;
grant execute on function erp_msg_cfg_set(text,jsonb) to anon, authenticated;
grant execute on function erp_msg_test(text,text,text) to anon, authenticated;
grant execute on function erp_msg_result(text,bigint) to anon, authenticated;
grant execute on function erp_pay_probe(text,text,text) to anon, authenticated;
grant execute on function erp_pay_probe_get(bigint) to anon, authenticated;
grant execute on function erp_super_purge(text,uuid,jsonb,text) to anon, authenticated;
