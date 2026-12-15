-- Modération des questions proposées (15 déc. 2026)
-- Les nouvelles propositions restent « pending » jusqu'à relecture.
-- status : pending (en attente) | approved (publiée) | rejected (refusée)
do $$
begin
  if not exists (select 1 from information_schema.columns where table_schema = 'public' and table_name = 'proposals' and column_name = 'status') then
    alter table public.proposals add column status text not null default 'pending' check (status in ('pending','approved','rejected'));
    alter table public.proposals add column review_note text;
    alter table public.proposals add column reviewed_at timestamptz;
    -- propositions déjà en ligne : on garde l'état actuel
    update public.proposals set status = case when hidden then 'rejected' else 'approved' end, reviewed_at = now();
  end if;
end $$;

create or replace function public.list_proposals()
returns table(id text, part text, text text) language sql stable security definer set search_path = public as $$
  select id, part, text from proposals where status = 'approved' and not hidden order by created_at;
$$;

select status, count(*) from public.proposals group by status;
