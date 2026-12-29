import { useState } from 'react';
import { Check, Copy } from 'lucide-react';

interface SetupGuideViewProps {
  authProvider: 'supabase' | 'local';
}

const SUPABASE_SCHEMA_SQL = `-- LinkGuard Supabase Schema (Users & URL_Analysis + RLS)
-- Paste into Supabase Dashboard -> SQL Editor -> New query -> Run

create table if not exists public.users (
  id uuid primary key references auth.users(id) on delete cascade,
  email text unique not null,
  full_name text not null default '',
  created_at timestamptz not null default now()
);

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

create index if not exists idx_url_analyses_user_created
  on public.url_analyses (user_id, created_at desc);

alter table public.users enable row level security;
alter table public.url_analyses enable row level security;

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

insert into public.users (id, email, full_name)
select id, coalesce(email, ''), coalesce(raw_user_meta_data->>'full_name', '')
from auth.users
on conflict (id) do nothing;`;

export function SetupGuideView({ authProvider }: SetupGuideViewProps) {
  const [copiedSql, setCopiedSql] = useState(false);

  const handleCopySql = async () => {
    try {
      await navigator.clipboard.writeText(SUPABASE_SCHEMA_SQL);
      setCopiedSql(true);
      setTimeout(() => setCopiedSql(false), 2000);
    } catch {
      // Clipboard unavailable
    }
  };

  return (
    <div className="max-w-4xl space-y-8">
      <section className="rounded-xl border border-slate-200 bg-white p-6">
        <h2 className="text-lg font-semibold tracking-tight text-slate-900">
          Current storage configuration
        </h2>
        <p className="mt-2 text-sm leading-relaxed text-slate-600">
          {authProvider === 'supabase'
            ? 'This deployment is connected to Supabase Auth and PostgreSQL. All user accounts and URL analyses are stored in your Supabase project with Row Level Security enforced.'
            : 'This instance is currently using local server persistence because SUPABASE_URL and SUPABASE_ANON_KEY are not set. Follow the steps below to switch seamlessly to your Supabase project on Render.'}
        </p>
      </section>

      <section className="rounded-xl border border-slate-200 bg-white">
        <div className="flex flex-col gap-3 border-b border-slate-200 px-6 py-5 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              01. Create tables and RLS policies in Supabase
            </h2>
            <p className="mt-1 text-sm text-slate-600">
              Open Supabase Dashboard → SQL Editor → New query, paste the SQL below, and click Run.
            </p>
          </div>
          <button
            type="button"
            onClick={handleCopySql}
            className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap"
          >
            {copiedSql ? (
              <Check className="h-3.5 w-3.5 text-emerald-700" aria-hidden="true" />
            ) : (
              <Copy className="h-3.5 w-3.5" aria-hidden="true" />
            )}
            <span>{copiedSql ? 'Copied SQL' : 'Copy SQL'}</span>
          </button>
        </div>
        <div className="overflow-x-auto bg-slate-50 p-6">
          <pre className="font-mono text-xs leading-relaxed text-slate-800">
            <code>{SUPABASE_SCHEMA_SQL}</code>
          </pre>
        </div>
      </section>

      <section className="rounded-xl border border-slate-200 bg-white p-6">
        <h2 className="text-base font-semibold text-slate-900">
          02. Deploy to Render from GitHub
        </h2>
        <ol className="mt-4 space-y-3 text-sm text-slate-700">
          <li className="flex gap-3">
            <span className="font-mono text-xs text-slate-400 tabular-nums">01</span>
            <span>Sync the latest project files to your GitHub repository.</span>
          </li>
          <li className="flex gap-3">
            <span className="font-mono text-xs text-slate-400 tabular-nums">02</span>
            <span>
              In Render, choose <strong>New + → Web Service</strong> and connect your GitHub repository.
            </span>
          </li>
          <li className="flex gap-3">
            <span className="font-mono text-xs text-slate-400 tabular-nums">03</span>
            <span>
              Set Build Command to <code className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-xs">npm install &amp;&amp; npm run build</code> and Start Command to <code className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-xs">npm start</code>.
            </span>
          </li>
          <li className="flex gap-3">
            <span className="font-mono text-xs text-slate-400 tabular-nums">04</span>
            <span>Add these environment variables from Supabase → Project Settings → API:</span>
          </li>
        </ol>

        <div className="mt-4 overflow-x-auto rounded-lg border border-slate-200">
          <table className="min-w-full divide-y divide-slate-200 text-left text-xs">
            <thead className="bg-slate-50 text-slate-500">
              <tr>
                <th className="px-4 py-2.5 font-medium">Variable</th>
                <th className="px-4 py-2.5 font-medium">Value</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 font-mono text-slate-800">
              <tr>
                <td className="px-4 py-2.5">SUPABASE_URL</td>
                <td className="px-4 py-2.5 text-slate-600">Your Supabase Project URL</td>
              </tr>
              <tr>
                <td className="px-4 py-2.5">SUPABASE_ANON_KEY</td>
                <td className="px-4 py-2.5 text-slate-600">Your Supabase publishable / anon key</td>
              </tr>
              <tr>
                <td className="px-4 py-2.5">NODE_ENV</td>
                <td className="px-4 py-2.5 text-slate-600">production</td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
