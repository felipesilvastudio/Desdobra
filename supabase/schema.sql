-- Desdobra · estrutura do banco no Supabase
-- Cole tudo no SQL Editor do Supabase e clique em Run. Pode rodar de novo sem problema.

-- ========== PERFIS ==========
create table if not exists public.profiles (
  id uuid primary key references auth.users on delete cascade,
  email text,
  name text,
  photo text,
  kind text not null default 'marca',          -- 'marca' ou 'pro'
  pro jsonb,                                    -- dados do perfil profissional (inclui WhatsApp, que é privado)
  share_feedback boolean not null default false,-- consentimento padrão para novos projetos
  plan text not null default 'trial',
  trial_start timestamptz not null default now(),
  is_admin boolean not null default false,
  created_at timestamptz not null default now(),
  last_seen timestamptz not null default now()
);
alter table public.profiles enable row level security;

create or replace function public.is_admin() returns boolean
language sql security definer stable set search_path = public as $$
  select coalesce((select is_admin from public.profiles where id = auth.uid()), false)
$$;

drop policy if exists "perfil: ver o próprio ou admin" on public.profiles;
create policy "perfil: ver o próprio ou admin" on public.profiles
  for select to authenticated using (id = auth.uid() or public.is_admin());
drop policy if exists "perfil: editar o próprio" on public.profiles;
create policy "perfil: editar o próprio" on public.profiles
  for update to authenticated using (id = auth.uid()) with check (id = auth.uid());

-- o usuário só edita estes campos (plano, teste e admin ficam protegidos)
revoke update on public.profiles from authenticated, anon;
grant update (name, photo, kind, pro, share_feedback, last_seen) on public.profiles to authenticated;

create or replace function public.handle_new_user() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  insert into public.profiles (id, email, name, kind, pro, share_feedback)
  values (
    new.id, new.email,
    coalesce(new.raw_user_meta_data->>'name', split_part(new.email, '@', 1)),
    coalesce(new.raw_user_meta_data->>'kind', 'marca'),
    new.raw_user_meta_data->'pro',
    coalesce((new.raw_user_meta_data->>'share_feedback')::boolean, false)
  ) on conflict (id) do nothing;
  return new;
end $$;
drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users
  for each row execute function public.handle_new_user();

-- ========== DIRETÓRIO DE PROFISSIONAIS (dados públicos, sem WhatsApp) ==========
create table if not exists public.pro_directory (
  id uuid primary key references auth.users on delete cascade,
  name text, photo text, type text, biz text, city text, link text,
  tags text[] not null default '{}', bio text, min text, lead text,
  listed boolean not null default true,
  updated_at timestamptz not null default now()
);
alter table public.pro_directory enable row level security;
drop policy if exists "diretório: ver listados" on public.pro_directory;
create policy "diretório: ver listados" on public.pro_directory
  for select to authenticated using (listed or id = auth.uid());
drop policy if exists "diretório: gerenciar o próprio" on public.pro_directory;
create policy "diretório: gerenciar o próprio" on public.pro_directory
  for all to authenticated using (id = auth.uid()) with check (id = auth.uid());

-- ========== PROJETOS ==========
create table if not exists public.projects (
  id text primary key,
  owner uuid not null default auth.uid() references auth.users on delete cascade,
  name text, count int not null default 1, warn int not null default 0, thumb text,
  share_feedback boolean not null default false, -- o dono autorizou o Olá Estúdio a ver
  updated_at timestamptz not null default now(),
  created_at timestamptz not null default now()
);
alter table public.projects enable row level security;
drop policy if exists "projetos: dono" on public.projects;
create policy "projetos: dono" on public.projects
  for all to authenticated using (owner = auth.uid()) with check (owner = auth.uid());
drop policy if exists "projetos: admin vê os compartilhados" on public.projects;
create policy "projetos: admin vê os compartilhados" on public.projects
  for select to authenticated using (share_feedback and public.is_admin());

-- ========== ARQUIVOS DOS PROJETOS (um .json por projeto) ==========
insert into storage.buckets (id, name, public) values ('projects', 'projects', false)
  on conflict (id) do nothing;
drop policy if exists "arquivos: dono" on storage.objects;
create policy "arquivos: dono" on storage.objects for all to authenticated
  using (bucket_id = 'projects' and (storage.foldername(name))[1] = auth.uid()::text)
  with check (bucket_id = 'projects' and (storage.foldername(name))[1] = auth.uid()::text);
drop policy if exists "arquivos: admin lê os compartilhados" on storage.objects;
create policy "arquivos: admin lê os compartilhados" on storage.objects for select to authenticated
  using (bucket_id = 'projects' and public.is_admin() and exists (
    select 1 from public.projects p
    where p.share_feedback and name = p.owner::text || '/' || p.id || '.json'));

-- ========== PAINEL DO ADMIN ==========
create or replace function public.admin_users()
returns table (id uuid, email text, name text, kind text, created_at timestamptz,
               last_seen timestamptz, projects bigint, shared bigint)
language sql security definer stable set search_path = public as $$
  select p.id, p.email, p.name, p.kind, p.created_at, p.last_seen,
         count(j.id), count(j.id) filter (where j.share_feedback)
  from public.profiles p left join public.projects j on j.owner = p.id
  where public.is_admin()
  group by p.id order by p.created_at desc
$$;

-- ========== DEPOIS DE CRIAR SUA CONTA NO APP ==========
-- Troque o e-mail abaixo pelo que você usou no Desdobra e rode só esta linha:
-- update public.profiles set is_admin = true where email = 'seu@email.com';
