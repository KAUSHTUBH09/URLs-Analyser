-- LinkGuard Supabase Schema (Phase 3 & Phase 4)
-- Paste this into Supabase Dashboard -> SQL Editor -> New query -> Run

-- 1. Users profile table (linked to Supabase Auth users)
create table if not exists public.users (
  id uuid primary key references auth.users(id) on delete cascade,
  email text unique not null,
  full_name text not null default '',
  created_at timestamptz not null default now()
);

-- 2. URL_Analysis table (stores per-user URL scan results)
create table if not exists public.url_analyses (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.users(id) on delete cascade,
  url text not null,
  hostname text not null,
  protocol text not null,
  risk_score integer not null check (risk_score >= 0 and risk_score <= 100),
  risk_level text not null check (risk_level in ('Low', 'Medium', 'High', 'Critical')),
  summary text not null,
  findings jsonb not null default '[]'::jsonb,
  recommendations jsonb not null default '[]'::jsonb,
  checks_passed integer not null default 0,
  checks_total integer not null default 0,
  created_at timestamptz not null default now()
);

-- Index for fast user scan history retrieval
create index if not exists idx_url_analyses_user_created
  on public.url_analyses (user_id, created_at desc);

-- 3. Enable Row Level Security (RLS) on both tables
alter table public.users enable row level security;
alter table public.url_analyses enable row level security;

-- 4. RLS Policies for public.users
drop policy if exists "Users can view own profile" on public.users;
create policy "Users can view own profile"
  on public.users for select
  using (auth.uid() = id);

drop policy if exists "Users can insert own profile" on public.users;
create policy "Users can insert own profile"
  on public.users for insert
  with check (auth.uid() = id);

drop policy if exists "Users can update own profile" on public.users;
create policy "Users can update own profile"
  on public.users for update
  using (auth.uid() = id)
  with check (auth.uid() = id);

-- 5. RLS Policies for public.url_analyses
drop policy if exists "Users can view own analyses" on public.url_analyses;
create policy "Users can view own analyses"
  on public.url_analyses for select
  using (auth.uid() = user_id);

drop policy if exists "Users can insert own analyses" on public.url_analyses;
create policy "Users can insert own analyses"
  on public.url_analyses for insert
  with check (auth.uid() = user_id);

drop policy if exists "Users can delete own analyses" on public.url_analyses;
create policy "Users can delete own analyses"
  on public.url_analyses for delete
  using (auth.uid() = user_id);

-- 6. Automatically sync new Supabase Auth signups into public.users
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer set search_path = public
as $$
begin
  insert into public.users (id, email, full_name)
  values (
    new.id,
    coalesce(new.email, ''),
    coalesce(new.raw_user_meta_data->>'full_name', '')
  )
  on conflict (id) do update
    set email = excluded.email;
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

-- 7. Backfill any accounts created before this schema was run
insert into public.users (id, email, full_name)
select id, coalesce(email, ''), coalesce(raw_user_meta_data->>'full_name', '')
from auth.users
on conflict (id) do nothing;
