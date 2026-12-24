-- ===== EV: competitor price fetch — return a trimmed page (no styles / svg / comments / external scripts / meta tags) instead of the full raw HTML.
-- Product data the app reads (JSON-LD, embedded JSON, product cards) is kept; typically 60–85% less data is sent to the browser,
-- which cuts the main server's outgoing traffic (the price comparison was one of its biggest consumers).
create or replace function erp_cp_trim(c text, ct text) returns text language plpgsql immutable as $$
declare t text := coalesce(c,''); m text;
begin
  if coalesce(ct,'') ilike '%json%' or left(ltrim(t),1) in ('{','[') then return left(t, 500000); end if;
  t := regexp_replace(t, '<style.*?</style>', ' ', 'gi');
  t := regexp_replace(t, '<svg.*?</svg>', ' ', 'gi');
  t := regexp_replace(t, '<!--.*?-->', ' ', 'g');
  t := regexp_replace(t, '<noscript.*?</noscript>', ' ', 'gi');
  t := regexp_replace(t, '<script[^>]*?\ssrc=[^>]*?>\s*?</script>', ' ', 'gi');
  t := regexp_replace(t, '<(link|meta|source|input)\s[^>]*?>', ' ', 'gi');
  -- inline scripts are kept only when they can hold product data (JSON-LD, Next.js data, prices)
  for m in select (regexp_matches(t, '(<script.*?</script>)', 'gi'))[1] loop
    if m !~* '(ld\+json|__NEXT_DATA__|price|"sku"|gtin)' then t := replace(t, m, ' '); end if;
  end loop;
  t := regexp_replace(t, '\s(style|srcset|sizes|data-src|data-srcset|loading|decoding|aria-[a-z-]+|onclick|onerror|onload)="[^"]*?"', '', 'gi');
  t := regexp_replace(t, '\s{2,}', ' ', 'g');
  return left(t, 500000);
end $$;
create or replace function erp_cp_get(_key text, _rids text) returns json language plpgsql security definer as $$
declare ii bigint[] := array(select (jsonb_array_elements_text(coalesce(nullif(_rids,''),'[]')::jsonb))::bigint);
begin
  return coalesce((select json_agg(json_build_object('id',r.id,'status',r.status_code,'body',erp_cp_trim(r.content, r.content_type),'err',r.error_msg,'ct',r.content_type))
    from net._http_response r join erp_cp_reqs q on q.id=r.id and q.key=_key where r.id = any(ii)),'[]'::json);
end $$;
grant execute on function erp_cp_get(text,text) to anon, authenticated;
select 'ev_cp_ok' as status;
