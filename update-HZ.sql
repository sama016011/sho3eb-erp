-- ===== HZ: 🚶 guests join the restaurant's door waitlist themselves by scanning a QR code, and follow their place live. Safe to re-run =====
-- Uses kv 'rwaitcfg' ({qr:true, avg:<minutes>, tables:<count>}) kept by the app; records go to the 'rwait' collection used by the app's waitlist.
create or replace function erp_rwait_join(_company uuid,_name text,_mobile text,_guests int,_branch text default '') returns json language plpgsql security definer as $$
declare c jsonb; mob text := left(regexp_replace(coalesce(_mobile,''),'[^0-9+]','','g'),16); nowms numeric := floor(extract(epoch from now())*1000); rid text; tok text; n int; pos int;
begin
  select data->'v' into c from erp_docs where company_id=_company and collection='kv' and id='rwaitcfg';
  if c is null or coalesce(c->>'qr','')<>'true' then raise exception 'WAIT_OFF'; end if;
  if length(regexp_replace(mob,'\D','','g'))<8 then raise exception 'BAD_MOBILE'; end if;
  select count(*) into n from erp_docs where company_id=_company and collection='rwait' and right(regexp_replace(coalesce(data->>'mobile',''),'\D','','g'),9)=right(regexp_replace(mob,'\D','','g'),9) and coalesce((data->>'at')::numeric,0)>nowms-3600000;
  if n>=3 then raise exception 'TOO_MANY'; end if;
  select count(*) into n from erp_docs where company_id=_company and collection='rwait' and data->>'status' in ('wait','notified') and coalesce((data->>'at')::numeric,0)>nowms-43200000;
  if n>=80 then raise exception 'FULL'; end if;
  rid := 'RW-'||nowms::bigint||'-'||substr(md5(random()::text),1,4); tok := md5(random()::text||clock_timestamp()::text||rid);
  perform erp_site_put(_company,'rwait',rid,jsonb_build_object('name',left(coalesce(nullif(btrim(_name),''),'ضيف'),60),'mobile',mob,'guests',least(greatest(coalesce(_guests,2),1),40),
    'status','wait','at',nowms,'branchId',left(coalesce(_branch,''),40),'src','qr','tok',tok,'by','📱 QR'));
  select count(*) into pos from erp_docs where company_id=_company and collection='rwait' and data->>'status' in ('wait','notified') and coalesce((data->>'at')::numeric,0)>nowms-43200000
    and coalesce(data->>'branchId','')=coalesce(_branch,'') and coalesce((data->>'at')::numeric,0)<=nowms;
  return json_build_object('id',rid,'tok',tok,'pos',pos,'eta',ceil(greatest(0,pos-coalesce(nullif(c->>'free','')::numeric,0))*coalesce(nullif(c->>'avg','')::numeric,45)/greatest(1,coalesce(nullif(c->>'tables','')::numeric,10))/5)*5);
end $$;
grant execute on function erp_rwait_join(uuid,text,text,int,text) to anon, authenticated;
create or replace function erp_rwait_pos(_company uuid,_id text,_tok text) returns json language plpgsql stable security definer as $$
declare d jsonb; c jsonb; pos int;
begin
  select data into d from erp_docs where company_id=_company and collection='rwait' and id=_id;
  if d is null or coalesce(d->>'tok','')<>coalesce(_tok,'') then return json_build_object('ok',false); end if;
  select data->'v' into c from erp_docs where company_id=_company and collection='kv' and id='rwaitcfg';
  select count(*) into pos from erp_docs where company_id=_company and collection='rwait' and data->>'status' in ('wait','notified')
    and coalesce(data->>'branchId','')=coalesce(d->>'branchId','') and coalesce((data->>'at')::numeric,0)<=coalesce((d->>'at')::numeric,0) and coalesce((data->>'at')::numeric,0)>coalesce((d->>'at')::numeric,0)-43200000;
  return json_build_object('ok',true,'status',d->>'status','name',d->>'name','guests',d->'guests','table',d->>'table','pos',case when d->>'status' in ('wait','notified') then pos else 0 end,
    'eta',ceil(greatest(0,pos-coalesce(nullif(c->>'free','')::numeric,0))*coalesce(nullif(c->>'avg','')::numeric,45)/greatest(1,coalesce(nullif(c->>'tables','')::numeric,10))/5)*5);
end $$;
grant execute on function erp_rwait_pos(uuid,text,text) to anon, authenticated;
create or replace function erp_rwait_leave(_company uuid,_id text,_tok text) returns json language plpgsql security definer as $$
declare d jsonb;
begin
  select data into d from erp_docs where company_id=_company and collection='rwait' and id=_id;
  if d is null or coalesce(d->>'tok','')<>coalesce(_tok,'') then return json_build_object('ok',false); end if;
  if d->>'status' in ('wait','notified') then perform erp_site_put(_company,'rwait',_id,d||jsonb_build_object('status','left','doneAt',floor(extract(epoch from now())*1000),'leftBy','guest')); end if;
  return json_build_object('ok',true);
end $$;
grant execute on function erp_rwait_leave(uuid,text,text) to anon, authenticated;
select 'hz_ok' as status;
