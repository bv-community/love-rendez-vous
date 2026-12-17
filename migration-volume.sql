-- Préparation à un pic de fréquentation (15 déc. 2026)
-- 1. Limites anti-robots par visiteur (adresse IP hachée avec un sel secret, effacée au bout de 24 h).
-- 2. Champ piège (honeypot) : un robot qui le remplit n'enregistre rien.
-- 3. Lien du PDF renvoyé par la base après l'inscription (PDF hébergés hors Supabase).
-- 4. Une seule requête pour la page communautaire, limitée aux 300 propositions les plus récentes.

-- Réglages privés (non lisibles par le public)
create table if not exists public.app_settings (k text primary key, v text);
alter table public.app_settings enable row level security;
revoke all on public.app_settings from anon, authenticated;
insert into public.app_settings(k, v) values
  ('salt', gen_random_uuid()::text),
  ('pdf_base', ''),      -- ex. https://github.com/bv-community/love-rendez-vous/releases/download/v1.0-beta/
  ('pdf_langs', '')      -- ex. fr,en,es,de,it (vide = PDF pas encore en ligne)
on conflict (k) do nothing;

-- Compteurs anti-abus (empreinte = md5(sel + IP), jamais l'IP en clair)
create table if not exists public.rate_hits (
  who    text not null,
  action text not null,
  at     timestamptz not null default now()
);
create index if not exists rate_hits_who on public.rate_hits(who, action, at);
create index if not exists rate_hits_at on public.rate_hits(at);
alter table public.rate_hits enable row level security;
revoke all on public.rate_hits from anon, authenticated;

create or replace function public._who()
returns text language plpgsql stable security definer set search_path = public as $$
declare h json; ip text;
begin
  begin h := nullif(current_setting('request.headers', true), '')::json; exception when others then h := null; end;
  ip := coalesce(h->>'cf-connecting-ip', trim(split_part(h->>'x-forwarded-for', ',', 1)), h->>'x-real-ip', 'inconnu');
  return md5((select v from app_settings where k = 'salt') || ip);
end $$;

-- Vrai si l'action est permise (et la compte), faux si la limite est atteinte
create or replace function public._hit(p_action text, p_max int, p_window interval)
returns boolean language plpgsql security definer set search_path = public as $$
declare w text := _who(); n int;
begin
  if random() < 0.02 then delete from rate_hits where at < now() - interval '1 day'; end if;
  select count(*) into n from rate_hits where who = w and action = p_action and at > now() - p_window;
  if n >= p_max then return false; end if;
  insert into rate_hits(who, action) values (w, p_action);
  return true;
end $$;

revoke execute on function public._who(), public._hit(text, int, interval) from public, anon, authenticated;

-- Lien du PDF pour une langue (repli anglais, puis français), null si pas encore en ligne
create or replace function public._pdf_url(p_lang text)
returns text language sql stable security definer set search_path = public as $$
  with s as (select (select v from app_settings where k = 'pdf_base') b,
                    string_to_array(nullif((select v from app_settings where k = 'pdf_langs'), ''), ',') l)
  select case when coalesce(b, '') = '' or l is null then null
              else b || 'questions-for-love-' ||
                   case when p_lang = any(l) then p_lang when 'en' = any(l) then 'en' when 'fr' = any(l) then 'fr' else l[1] end
                   || '.pdf' end
  from s;
$$;
revoke execute on function public._pdf_url(text) from public, anon, authenticated;

-- Inscription : renvoie le lien du PDF. Robots (piège rempli) et excès : rien n'est enregistré.
drop function if exists public.signup(text, text, text);
drop function if exists public.signup(text, text, text, text);
create function public.signup(p_email text, p_prenom text default null, p_lang text default null, p_hp text default null)
returns text language plpgsql security definer set search_path = public as $$
begin
  if coalesce(p_hp, '') = '' and _hit('signup', 20, interval '1 hour') then
    insert into signups(email, prenom, lang)
    values (lower(trim(p_email)), nullif(trim(p_prenom), ''), p_lang)
    on conflict (email) do nothing;
  end if;
  return _pdf_url(p_lang);
end $$;

-- Proposer une question : 5 par visiteur et par jour, 10 par adresse IP et par jour ;
-- au-delà de 60 propositions en une heure (afflux), les nouvelles restent en attente de relecture.
drop function if exists public.propose(text, text, text, text, uuid);
drop function if exists public.propose(text, text, text, text, uuid, text);
create function public.propose(p_id text, p_part text, p_text text, p_lang text, p_voter uuid, p_hp text default null)
returns text language plpgsql security definer set search_path = public as $$
declare
  t text := regexp_replace(trim(p_text), '\s+', ' ', 'g');
  letters text := regexp_replace(t, '[^[:alpha:]]', '', 'g');
  reason text := null;
begin
  if coalesce(p_hp, '') <> '' then return 'pending'; end if;
  if (select count(*) from votes v join proposals p on p.id = v.question_id
      where v.voter = p_voter and p.created_at > now() - interval '1 day') >= 5 then
    raise exception 'too many proposals';
  end if;
  if not _hit('propose', 10, interval '1 day') then raise exception 'too many proposals'; end if;

  if t ~* '(https?://|www\.|\m[a-z0-9-]+\.(com|fr|net|org|io|ru|xyz|info|biz|co)\M)' then reason := 'lien';
  elsif t ~* '[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}' then reason := 'email';
  elsif t ~ '(\+?[0-9][ .-]?){9,}' then reason := 'numéro de téléphone';
  elsif array_length(regexp_split_to_array(t, ' '), 1) < 3 then reason := 'trop court';
  elsif length(letters) < 0.6 * length(regexp_replace(t, '\s', '', 'g')) then reason := 'peu de lettres';
  elsif length(letters) >= 12 and letters = upper(letters) then reason := 'tout en majuscules';
  elsif t ~ '(.)\1{4,}' then reason := 'caractères répétés';
  elsif t ~* '\m(putain|merde|connard|connasse|salope|encul\w*|pute|nique|bite|chatte|fuck\w*|shit|bitch|cunt|dick|pussy|asshole|mierda|puta|joder|coño|gilipollas|scheiße|scheisse|fotze|arschloch|hure|cazzo|stronzo|puttana|vaffanculo|porn\w*|sexe|viagra|casino|crypto|bitcoin)\M' then reason := 'mot à vérifier';
  elsif exists (select 1 from proposals where lower(regexp_replace(text, '\W', '', 'g')) = lower(regexp_replace(t, '\W', '', 'g'))) then reason := 'doublon';
  elsif (select count(*) from proposals where created_at > now() - interval '1 hour') >= 60 then reason := 'afflux';
  end if;

  insert into proposals(id, part, text, lang, status, review_note, reviewed_at)
  values (p_id, p_part, t, p_lang,
          case when reason is null then 'approved' else 'pending' end,
          case when reason is null then 'auto : publié' else 'auto : ' || reason end,
          null);
  insert into votes(voter, question_id) values (p_voter, p_id) on conflict do nothing;
  return case when reason is null then 'approved' else 'pending' end;
end $$;

-- Voter : seulement pour une question du carnet (b1…b99) ou une proposition publiée ; 300 votes par IP et par heure
create or replace function public.set_vote(p_voter uuid, p_question text, p_on boolean)
returns void language plpgsql security definer set search_path = public as $$
begin
  if p_on then
    if not (p_question ~ '^b[1-9][0-9]?$' or exists (select 1 from proposals where id = p_question and status = 'approved' and not hidden)) then
      raise exception 'unknown question';
    end if;
    if not _hit('vote', 300, interval '1 hour') then raise exception 'too many votes'; end if;
    insert into votes(voter, question_id) values (p_voter, p_question) on conflict do nothing;
  else
    delete from votes where voter = p_voter and question_id = p_question;
  end if;
end $$;

-- Page communautaire en une seule requête
create or replace function public.community(p_voter uuid)
returns json language sql stable security definer set search_path = public as $$
  select json_build_object(
    'proposals', (select coalesce(json_agg(json_build_object('id', id, 'part', part, 'text', text) order by created_at), '[]'::json)
                  from (select id, part, text, created_at from proposals where status = 'approved' and not hidden
                        order by created_at desc limit 300) x),
    'counts',    (select coalesce(json_agg(json_build_object('question_id', question_id, 'n', n)), '[]'::json)
                  from (select question_id, count(*) n from votes group by question_id) c),
    'mine',      (select coalesce(json_agg(question_id), '[]'::json) from votes where voter = p_voter)
  );
$$;

create index if not exists votes_question on public.votes(question_id);
create index if not exists proposals_created on public.proposals(created_at);

revoke execute on function public.signup(text, text, text, text), public.propose(text, text, text, text, uuid, text),
  public.set_vote(uuid, text, boolean), public.community(uuid) from public;
grant execute on function public.signup(text, text, text, text), public.propose(text, text, text, text, uuid, text),
  public.set_vote(uuid, text, boolean), public.community(uuid) to anon, authenticated;

notify pgrst, 'reload schema';
select 'ok' as migration_volume;
