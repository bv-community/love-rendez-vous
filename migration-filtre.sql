-- Publication immédiate avec filtre automatique (15 déc. 2026)
-- Une proposition « propre » est publiée tout de suite (approved).
-- Si le filtre détecte un doute, elle reste en attente (pending) avec la raison dans review_note.
drop function if exists public.propose(text, text, text, text, uuid);

create function public.propose(p_id text, p_part text, p_text text, p_lang text, p_voter uuid)
returns text language plpgsql security definer set search_path = public as $$
declare
  t text := regexp_replace(trim(p_text), '\s+', ' ', 'g');
  letters text := regexp_replace(t, '[^[:alpha:]]', '', 'g');
  reason text := null;
begin
  if (select count(*) from votes v join proposals p on p.id = v.question_id
      where v.voter = p_voter and p.created_at > now() - interval '1 day') >= 5 then
    raise exception 'too many proposals';
  end if;

  if t ~* '(https?://|www\.|\m[a-z0-9-]+\.(com|fr|net|org|io|ru|xyz|info|biz|co)\M)' then reason := 'lien';
  elsif t ~* '[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}' then reason := 'email';
  elsif t ~ '(\+?[0-9][ .-]?){9,}' then reason := 'numéro de téléphone';
  elsif array_length(regexp_split_to_array(t, ' '), 1) < 3 then reason := 'trop court';
  elsif length(letters) < 0.6 * length(regexp_replace(t, '\s', '', 'g')) then reason := 'peu de lettres';
  elsif length(letters) >= 12 and letters = upper(letters) then reason := 'tout en majuscules';
  elsif t ~ '(.)\1{4,}' then reason := 'caractères répétés';
  elsif t ~* '\m(putain|merde|connard|connasse|salope|encul\w*|pute|nique|bite|chatte|fuck\w*|shit|bitch|cunt|dick|pussy|asshole|mierda|puta|joder|coño|gilipollas|scheiße|scheisse|fotze|arschloch|hure|cazzo|stronzo|puttana|vaffanculo|porn\w*|sexe|viagra|casino|crypto|bitcoin)\M' then reason := 'mot à vérifier';
  elsif exists (select 1 from proposals where lower(regexp_replace(text, '\W', '', 'g')) = lower(regexp_replace(t, '\W', '', 'g'))) then reason := 'doublon';
  end if;

  insert into proposals(id, part, text, lang, status, review_note, reviewed_at)
  values (p_id, p_part, t, p_lang,
          case when reason is null then 'approved' else 'pending' end,
          case when reason is null then 'auto : publié' else 'auto : ' || reason end,
          null);
  insert into votes(voter, question_id) values (p_voter, p_id) on conflict do nothing;
  return case when reason is null then 'approved' else 'pending' end;
end $$;

revoke execute on function public.propose(text, text, text, text, uuid) from public;
grant execute on function public.propose(text, text, text, text, uuid) to anon, authenticated;
