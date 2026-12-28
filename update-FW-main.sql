-- FW (main server only): allow the relay commands for the free permanent link through the Oracle server
do $d$ declare f text; begin select pg_get_functiondef(p.oid) into f from pg_proc p where proname='erp_server_cmd_add' limit 1;
  if f is not null and position('relay_add' in f)=0 and position('''g_reboot''' in f)>0 then
    f := replace(f,'''g_reboot''','''g_reboot'',''relay_key'',''relay_on'',''relay_off'',''relay_add'',''relay_del'''); execute f; end if; end $d$;
select case when position('relay_add' in (select pg_get_functiondef(p.oid) from pg_proc p where proname='erp_server_cmd_add' limit 1))>0 then 'fw_ok' else 'fw_missing' end as status;
