-- ===== DA: technical support tickets (unified support link, one support account per company). Safe to re-run =====
create table if not exists erp_sup_accounts(company_id uuid primary key references erp_companies(id) on delete cascade, username text unique not null, pass_hash text not null, updated_at timestamptz not null default now());
create table if not exists erp_sup_sessions(token text primary key, company_id uuid not null references erp_companies(id) on delete cascade, expires_at timestamptz not null default now()+interval '30 days');
create table if not exists erp_tickets(id bigserial primary key, no text unique, company_id uuid not null references erp_companies(id) on delete cascade, title text, severity text not null default 'normal', section text, body text, contact text,
  diag jsonb not null default '{}'::jsonb, att jsonb not null default '[]'::jsonb, status text not null default 'new', log jsonb not null default '[]'::jsonb,
  created_at timestamptz not null default now(), updated_at timestamptz not null default now(), resolved_at timestamptz, seen_super boolean not null default false, seen_co boolean not null default true);
create index if not exists erp_tickets_co on erp_tickets(company_id, id desc);
alter table erp_sup_accounts enable row level security;
alter table erp_sup_sessions enable row level security;
alter table erp_tickets enable row level security;
create or replace function erp_sup_auth(_tok text) returns uuid language plpgsql security definer stable as $$
declare c uuid;
begin
  select company_id into c from erp_sup_sessions where token=_tok and expires_at>now();
  if c is null then raise exception 'SUP_AUTH'; end if;
  return c;
end $$;
revoke execute on function erp_sup_auth(text) from public, anon, authenticated;
create or replace function erp_sup_login(_username text,_password text) returns json language plpgsql security definer as $$
declare a erp_sup_accounts; c erp_companies; tok text; un text := lower(trim(coalesce(_username,''))); g text;
begin
  g := erp_login_guard('sup:'||un); if g is not null then return json_build_object('error',g); end if;
  select * into a from erp_sup_accounts where username=un;
  if a.company_id is null or a.pass_hash<>crypt(coalesce(_password,''),a.pass_hash) then
    return json_build_object('error','BAD_CREDENTIALS:'||erp_login_failed('sup:'||un)); end if;
  delete from erp_login_fails where username='sup:'||un;
  delete from erp_sup_sessions where expires_at<now();
  tok := encode(gen_random_bytes(24),'hex');
  insert into erp_sup_sessions(token,company_id) values(tok,a.company_id);
  select * into c from erp_companies where id=a.company_id;
  return json_build_object('token',tok,'company',json_build_object('id',c.id,'name',c.name,'link',c.link,'logo',c.logo),'username',un);
end $$;
create or replace function erp_tk_row(t erp_tickets,_full boolean) returns jsonb language sql stable as $$
  select jsonb_build_object('id',t.id,'no',t.no,'title',t.title,'severity',t.severity,'section',t.section,'status',t.status,'contact',t.contact,'created_at',t.created_at,'updated_at',t.updated_at,'resolved_at',t.resolved_at,
    'seen_super',t.seen_super,'seen_co',t.seen_co,'company_id',t.company_id,'company',(select name from erp_companies where id=t.company_id),'n_att',jsonb_array_length(t.att),'n_log',jsonb_array_length(t.log))
   || case when _full then jsonb_build_object('body',t.body,'diag',t.diag,'att',t.att,'log',t.log) else '{}'::jsonb end $$;
create or replace function erp_ticket_new(_tok text,_t jsonb) returns json language plpgsql security definer as $$
declare c uuid := erp_sup_auth(_tok); r erp_tickets; sev text := coalesce(nullif(_t->>'severity',''),'normal');
begin
  if coalesce(trim(_t->>'title'),'')='' then raise exception 'TITLE_REQUIRED'; end if;
  if sev not in ('critical','high','medium','normal','low','question') then sev := 'normal'; end if;
  if (select count(*) from erp_tickets where company_id=c and created_at>now()-interval '1 hour')>=30 then raise exception 'RATE_LIMIT'; end if;
  insert into erp_tickets(company_id,title,severity,section,body,contact,diag,att,log)
   values(c,left(_t->>'title',200),sev,left(_t->>'section',80),left(_t->>'body',20000),left(_t->>'contact',200),coalesce(_t->'diag','{}'::jsonb),
     coalesce(case when jsonb_typeof(_t->'att')='array' then _t->'att' end,'[]'::jsonb),
     jsonb_build_array(jsonb_build_object('at',now(),'by',coalesce(_t->>'contact','الشركة'),'side','co','action','create','text','إنشاء التذكرة')))
   returning * into r;
  update erp_tickets set no='T-'||to_char(now(),'YYMM')||'-'||lpad(r.id::text,5,'0') where id=r.id returning * into r;
  return erp_tk_row(r,false)::json;
end $$;
create or replace function erp_ticket_list(_tok text) returns json language plpgsql security definer stable as $$
declare c uuid := erp_sup_auth(_tok);
begin
  return coalesce((select json_agg(erp_tk_row(t,false) order by t.id desc) from erp_tickets t where t.company_id=c),'[]'::json);
end $$;
create or replace function erp_ticket_get(_tok text,_id bigint) returns json language plpgsql security definer as $$
declare c uuid := erp_sup_auth(_tok); r erp_tickets;
begin
  update erp_tickets set seen_co=true where id=_id and company_id=c returning * into r;
  if r.id is null then raise exception 'NOT_FOUND'; end if;
  return erp_tk_row(r,true)::json;
end $$;
create or replace function erp_ticket_reply(_tok text,_id bigint,_text text,_att jsonb,_by text) returns json language plpgsql security definer as $$
declare c uuid := erp_sup_auth(_tok); r erp_tickets;
begin
  update erp_tickets set log=log||jsonb_build_array(jsonb_build_object('at',now(),'by',coalesce(nullif(_by,''),'الشركة'),'side','co','action','reply','text',left(coalesce(_text,''),8000))),
    att=att||coalesce(case when jsonb_typeof(_att)='array' then _att end,'[]'::jsonb),
    status=case when status in ('resolved','closed') then 'reopened' else status end, seen_super=false, updated_at=now()
   where id=_id and company_id=c returning * into r;
  if r.id is null then raise exception 'NOT_FOUND'; end if;
  return erp_tk_row(r,true)::json;
end $$;
create or replace function erp_ticket_counts(_tok text) returns json language plpgsql security definer stable as $$
declare c uuid := erp_sup_auth(_tok);
begin
  return json_build_object('open',(select count(*) from erp_tickets where company_id=c and status not in ('resolved','closed')),'unseen',(select count(*) from erp_tickets where company_id=c and not seen_co));
end $$;
create or replace function erp_super_tickets(_token text) returns json language plpgsql security definer stable as $$
declare me erp_users;
begin
  me := erp_auth_super(_token);
  return coalesce((select json_agg(erp_tk_row(t,false) order by (t.status in ('resolved','closed')), t.id desc) from erp_tickets t),'[]'::json);
end $$;
create or replace function erp_super_ticket_get(_token text,_id bigint) returns json language plpgsql security definer as $$
declare me erp_users; r erp_tickets;
begin
  me := erp_auth_super(_token);
  update erp_tickets set seen_super=true where id=_id returning * into r;
  if r.id is null then raise exception 'NOT_FOUND'; end if;
  return erp_tk_row(r,true)::json;
end $$;
create or replace function erp_super_ticket_set(_token text,_id bigint,_status text,_text text,_att jsonb) returns json language plpgsql security definer as $$
declare me erp_users; r erp_tickets; st text := coalesce(nullif(_status,''),'');
begin
  me := erp_auth_super(_token);
  if st<>'' and st not in ('new','in_progress','waiting','resolved','closed','reopened') then raise exception 'BAD_STATUS'; end if;
  update erp_tickets set status=case when st<>'' then st else status end,
    resolved_at=case when st='resolved' then now() when st in ('new','in_progress','waiting','reopened') then null else resolved_at end,
    log=log||jsonb_build_array(jsonb_build_object('at',now(),'by',coalesce(me.name,me.username,'الدعم الفني'),'side','sup','action',case when st<>'' then st else 'reply' end,'text',left(coalesce(_text,''),8000))),
    att=att||coalesce(case when jsonb_typeof(_att)='array' then _att end,'[]'::jsonb),
    seen_co=false, seen_super=true, updated_at=now()
   where id=_id returning * into r;
  if r.id is null then raise exception 'NOT_FOUND'; end if;
  return erp_tk_row(r,true)::json;
end $$;
create or replace function erp_super_ticket_counts(_token text) returns json language plpgsql security definer stable as $$
declare me erp_users;
begin
  me := erp_auth_super(_token);
  return json_build_object('unseen',(select count(*) from erp_tickets where not seen_super),'open',(select count(*) from erp_tickets where status not in ('resolved','closed')),
    'critical',(select count(*) from erp_tickets where status not in ('resolved','closed') and severity='critical'));
end $$;
create or replace function erp_super_support_list(_token text) returns json language plpgsql security definer stable as $$
declare me erp_users;
begin
  me := erp_auth_super(_token);
  return coalesce((select json_agg(json_build_object('id',c.id,'name',c.name,'link',c.link,'username',a.username,'updated_at',a.updated_at,
     'open',(select count(*) from erp_tickets t where t.company_id=c.id and t.status not in ('resolved','closed'))) order by c.name) from erp_companies c left join erp_sup_accounts a on a.company_id=c.id),'[]'::json);
end $$;
create or replace function erp_super_support_set(_token text,_company uuid,_username text,_password text) returns json language plpgsql security definer as $$
declare me erp_users; un text := lower(trim(coalesce(_username,'')));
begin
  me := erp_auth_super(_token);
  if un='' then delete from erp_sup_accounts where company_id=_company; delete from erp_sup_sessions where company_id=_company; return json_build_object('ok',true,'removed',true); end if;
  if un !~ '^[a-z0-9._-]{3,40}$' then raise exception 'BAD_USERNAME'; end if;
  if exists(select 1 from erp_sup_accounts where username=un and company_id<>_company) then raise exception 'USERNAME_TAKEN'; end if;
  if coalesce(_password,'')='' then
    if not exists(select 1 from erp_sup_accounts where company_id=_company) then raise exception 'PASSWORD_REQUIRED'; end if;
    update erp_sup_accounts set username=un, updated_at=now() where company_id=_company;
  else
    if length(_password)<6 then raise exception 'PASSWORD_SHORT'; end if;
    insert into erp_sup_accounts(company_id,username,pass_hash) values(_company,un,crypt(_password,gen_salt('bf')))
      on conflict(company_id) do update set username=excluded.username, pass_hash=excluded.pass_hash, updated_at=now();
    delete from erp_sup_sessions where company_id=_company;
  end if;
  return json_build_object('ok',true);
end $$;
grant execute on function erp_sup_login(text,text) to anon, authenticated;
grant execute on function erp_ticket_new(text,jsonb) to anon, authenticated;
grant execute on function erp_ticket_list(text) to anon, authenticated;
grant execute on function erp_ticket_get(text,bigint) to anon, authenticated;
grant execute on function erp_ticket_reply(text,bigint,text,jsonb,text) to anon, authenticated;
grant execute on function erp_ticket_counts(text) to anon, authenticated;
grant execute on function erp_super_tickets(text) to anon, authenticated;
grant execute on function erp_super_ticket_get(text,bigint) to anon, authenticated;
grant execute on function erp_super_ticket_set(text,bigint,text,text,jsonb) to anon, authenticated;
grant execute on function erp_super_ticket_counts(text) to anon, authenticated;
grant execute on function erp_super_support_list(text) to anon, authenticated;
grant execute on function erp_super_support_set(text,uuid,text,text) to anon, authenticated;
select 'da_ok' as status;

create or replace function erp_docs_guard() returns trigger language plpgsql security definer as $$
declare r text := coalesce(current_setting('erp.role', true),''); u text := coalesce(current_setting('erp.user', true),'');
  adm boolean; prot text[] := array['permcfg','flow','unvoidUsers','revertUsers','auditcfg','trial','docDays','iplock','prodflow','purchcfg','posx','expflow','expcats','purchbudget'];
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
