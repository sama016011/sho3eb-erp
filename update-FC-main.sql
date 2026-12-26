
-- ===== FC (main server S1 only): relay for reset codes by e-mail or SMS (private key stays on the main server) =====
create or replace function erp_mail_relay2(_box text) returns json language plpgsql security definer as $$
declare pk text := (select v->>'priv' from erp_platform where k='mailrelay_priv'); j jsonb; to_ text; ch text; n int; rid bigint; txt text; sub text;
begin
  if pk is null then return json_build_object('error','RELAY_OFF'); end if;
  begin j := pgp_pub_decrypt(decode(_box,'base64'),dearmor(pk))::jsonb; exception when others then return json_build_object('error','BAD_BOX'); end;
  if abs(extract(epoch from now()) - coalesce((j->>'ts')::numeric,0)) > 600 then return json_build_object('error','BOX_OLD'); end if;
  ch := case when j->>'ch'='sms' then 'sms' else 'email' end;
  begin to_ := erp_msg_norm(ch, j->>'to'); exception when others then return json_build_object('error','OTP_BAD_DEST'); end;
  select count(*) into n from erp_login_fails where username='relay:'||to_ and at > now()-interval '1 hour'; if n >= 5 then return json_build_object('error','FP_LIMIT'); end if;
  insert into erp_login_fails(username,ip) values('relay:'||to_, erp_req_ip());
  if ch='sms' then txt := 'رمز استعادة كلمة المرور: '||coalesce(j->>'code','')||' — '||left(coalesce(j->>'co',''),30)||'. صالح 15 دقيقة، لا تشاركه.';
  else txt := 'رمز استعادة كلمة المرور'||case when coalesce(j->>'user','')<>'' then ' لحساب ('||(j->>'user')||')' else '' end||': '||coalesce(j->>'code','')||E'\n'||coalesce(j->>'co','')||E'\nصالح لمدة 15 دقيقة ولمرة واحدة. إذا لم تطلب ذلك تجاهل الرسالة ولا تشارك الرمز مع أحد.'; end if;
  sub := 'استعادة كلمة المرور — '||coalesce(j->>'co','');
  begin rid := erp_msg_send(ch, to_, txt, coalesce(j->>'code',''), sub); exception when others then return json_build_object('error',case when sqlerrm like '%OTP_NOCFG%' then 'OTP_NOCFG' else 'SEND_FAIL' end); end;
  return json_build_object('ok',true,'ch',ch);
end $$;
grant execute on function erp_mail_relay2(text) to anon, authenticated;
select 'fc_main_ok' as status;
