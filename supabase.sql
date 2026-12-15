-- Love Rendezvous : base de données du site (Supabase, offre gratuite)
-- À coller une seule fois dans Supabase > SQL Editor > New query, puis « Run ».
-- Les tables sont fermées au public : le site passe uniquement par les fonctions ci-dessous.

create table if not exists public.signups (
  email      text primary key check (char_length(email) between 5 and 254 and email like '%_@_%._%'),
  prenom     text check (char_length(prenom) <= 80),
  lang       text check (char_length(lang) <= 5),
  created_at timestamptz not null default now()
);

create table if not exists public.proposals (
  id         text primary key check (char_length(id) <= 40),
  part       text check (char_length(part) <= 80),
  text       text not null check (char_length(text) between 8 and 400),
  lang       text check (char_length(lang) <= 5),
  hidden     boolean not null default false,   -- cocher pour masquer une proposition (modération)
  status     text not null default 'pending' check (status in ('pending','approved','rejected')),  -- relecture avant publication
  review_note text,
  reviewed_at timestamptz,
  created_at timestamptz not null default now()
);

create table if not exists public.votes (
  voter       uuid not null,
  question_id text not null check (char_length(question_id) <= 40),
  created_at  timestamptz not null default now(),
  primary key (voter, question_id)
);

alter table public.signups   enable row level security;
alter table public.proposals enable row level security;
alter table public.votes     enable row level security;
revoke all on public.signups, public.proposals, public.votes from anon, authenticated;

-- Inscription au téléchargement (un email = une ligne, pas de doublon)
create or replace function public.signup(p_email text, p_prenom text default null, p_lang text default null)
returns void language sql security definer set search_path = public as $$
  insert into signups(email, prenom, lang)
  values (lower(trim(p_email)), nullif(trim(p_prenom), ''), p_lang)
  on conflict (email) do nothing;
$$;

-- Proposer une question (limite : 5 par visiteur et par jour). Filtre automatique : publiée tout de suite, sauf doute (pending).
create or replace function public.propose(p_id text, p_part text, p_text text, p_lang text, p_voter uuid)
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


create or replace function public.list_proposals()
returns table(id text, part text, text text) language sql stable security definer set search_path = public as $$
  select id, part, text from proposals where status = 'approved' and not hidden order by created_at;
$$;

-- Voter / retirer son vote
create or replace function public.set_vote(p_voter uuid, p_question text, p_on boolean)
returns void language plpgsql security definer set search_path = public as $$
begin
  if p_on then
    insert into votes(voter, question_id) values (p_voter, p_question) on conflict do nothing;
  else
    delete from votes where voter = p_voter and question_id = p_question;
  end if;
end $$;

create or replace function public.vote_counts()
returns table(question_id text, n bigint) language sql stable security definer set search_path = public as $$
  select question_id, count(*) from votes group by question_id;
$$;

create or replace function public.my_votes(p_voter uuid)
returns table(question_id text) language sql stable security definer set search_path = public as $$
  select question_id from votes where voter = p_voter;
$$;

revoke execute on function public.signup(text, text, text), public.propose(text, text, text, text, uuid),
  public.list_proposals(), public.set_vote(uuid, text, boolean), public.vote_counts(), public.my_votes(uuid) from public;
grant execute on function public.signup(text, text, text), public.propose(text, text, text, text, uuid),
  public.list_proposals(), public.set_vote(uuid, text, boolean), public.vote_counts(), public.my_votes(uuid) to anon, authenticated;
