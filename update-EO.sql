-- ===== EO: internal controls enforced by the database (period close, stock freeze for stocktaking, approval limits by amount)
-- The settings live in the company kv document 'ctl' (written from «الإعدادات ← الضوابط والرقابة الداخلية»).
-- Checks run only for requests made by a signed-in user (erp.role is set by erp_auth); server-to-server sync and moves are not affected.
create or replace function erp_docs_ctl() returns trigger language plpgsql security definer as $$
declare r text := coalesce(current_setting('erp.role', true),''); u text := coalesce(current_setting('erp.user', true),'');
  cfg jsonb; lk jsonb; fz jsonb; lm jsonb; d_new numeric; d_old numeric; lday int; t text; st_new text; st_old text;
  amt numeric; lim numeric; br text[]; fb jsonb; stock_t text[] := array['SALE','PURCHASE','SRETURN','PRETURN','POSRETURN','RECEIVE','ADJIN','ADJOUT','TRANSFER','MFG','POS','CREQ'];
begin
  if r='' then return NEW; end if;
  -- only the owner or a manager may change the controls themselves
  if NEW.collection='kv' and NEW.id='ctl' then
    if r not in ('owner','manager') then raise exception 'FORBIDDEN'; end if;
    if r='manager' and TG_OP='UPDATE' and ((NEW.data->'v') - 'freeze') is distinct from ((OLD.data->'v') - 'freeze') then raise exception 'FORBIDDEN'; end if;
    return NEW;
  end if;
  if NEW.collection not in ('invoice','voucher','journal') then return NEW; end if;
  if TG_OP='UPDATE' and NEW.data=OLD.data then return NEW; end if;
  select data->'v' into cfg from erp_docs where company_id=NEW.company_id and collection='kv' and id='ctl';
  if cfg is null then return NEW; end if;
  t := coalesce(NEW.data->>'type', NEW.data->>'kind', '');
  -- 1) accounting period close
  lk := cfg->'lock';
  if coalesce((lk->>'on')::boolean,false) and coalesce(lk->>'until','')<>'' and not (coalesce((lk->>'ownerBypass')::boolean,false) and r='owner') then
    lday := (lk->>'until')::date - date '1970-01-01';
    begin d_new := nullif(NEW.data->>'date','')::numeric; exception when others then d_new := null; end;
    if TG_OP='UPDATE' then begin d_old := nullif(OLD.data->>'date','')::numeric; exception when others then d_old := null; end; end if;
    if (d_new is not null and d_new<=lday) or (d_old is not null and d_old<=lday) then raise exception 'PERIOD_LOCKED:%', lk->>'until'; end if;
  end if;
  -- 2) stock freeze for stocktaking
  fz := cfg->'freeze';
  if NEW.collection='invoice' and coalesce((fz->>'on')::boolean,false) and t=any(stock_t)
     and not (t in ('ADJIN','ADJOUT') and coalesce((fz->>'allowAdj')::boolean,true) and (NEW.data->>'srcType'='ANNCOUNT' or coalesce((NEW.data->>'fromCount')::boolean,false))) then
    fb := coalesce(fz->'branches','[]'::jsonb);
    br := array[NEW.data->>'branchId', NEW.data->>'fromBranch', NEW.data->>'toBranch'];
    if jsonb_array_length(fb)=0 or exists(select 1 from jsonb_array_elements_text(fb) x where x=any(br)) then raise exception 'STOCK_FROZEN'; end if;
  end if;
  -- 3) approval limits by amount (owner has no limit)
  lm := cfg->'limits';
  if coalesce((lm->>'on')::boolean,false) and r<>'owner' and NEW.collection in ('invoice','voucher','journal') then
    st_new := coalesce(NEW.data->>'status','draft'); st_old := case when TG_OP='UPDATE' then coalesce(OLD.data->>'status','draft') else 'draft' end;
    if st_new is distinct from st_old and (st_new='confirmed' or (coalesce((lm->>'allSteps')::boolean,false) and st_new in ('submitted','reviewed','accountReviewed','posted')))
       and (jsonb_array_length(coalesce(lm->'types','[]'::jsonb))=0 or (lm->'types') ? (case when NEW.collection='journal' then 'JE' else t end)) then
      begin amt := coalesce(nullif(NEW.data->>'total','')::numeric, nullif(NEW.data->>'amount','')::numeric, 0); exception when others then amt := 0; end;
      begin
        lim := coalesce(nullif(lm->'users'->>u,'')::numeric, nullif(lm->'role'->>r,'')::numeric, nullif(lm->>'def','')::numeric);
      exception when others then lim := null; end;
      if lim is not null and amt>lim then raise exception 'APPROVAL_LIMIT:%', lim; end if;
    end if;
  end if;
  return NEW;
end $$;
drop trigger if exists erp_docs_ctl on erp_docs;
create trigger erp_docs_ctl before insert or update on erp_docs for each row execute function erp_docs_ctl();
select 'eo_ctl_ok' as status;
