create extension if not exists fuzzystrmatch with schema extensions;
create schema if not exists game;
revoke all on schema game from public;

create table game.players(
  id uuid primary key default gen_random_uuid(), token_hash bytea unique not null,
  name text not null check (char_length(name) between 1 and 24),
  admin boolean not null default false, blocked boolean not null default false,
  created_at timestamptz not null default now());
create table game.photos(
  id uuid primary key default gen_random_uuid(), path text unique not null default gen_random_uuid()::text||'.jpg',
  player uuid not null references game.players on delete cascade,
  street text not null check (char_length(street) between 1 and 120), city text not null check (char_length(city) between 1 and 80),
  clue text not null default '' check (char_length(clue)<=140),
  w int not null check (w between 1 and 4000), h int not null check (h between 1 and 4000),
  fx real not null check (fx between 0 and 1), fy real not null check (fy between 0 and 1),
  status text not null default 'new' check (status in ('new','held','pending','live','removed')),
  created_at timestamptz not null default now());
create index on game.photos(status, created_at desc);
create index on game.photos(player);
create table game.plays(
  photo uuid references game.photos on delete cascade, player uuid references game.players on delete cascade,
  stage int not null default 0, pot int not null default 100, tries int not null default 3,
  clue_used boolean not null default false, street_ok boolean not null default false, city_ok boolean not null default false,
  done boolean not null default false, score int not null default 0, updated_at timestamptz not null default now(),
  primary key(photo, player));
create index on game.plays(player);
create table game.reports(photo uuid references game.photos on delete cascade, player uuid references game.players on delete cascade, primary key(photo,player));
create index on game.reports(player);
create table game.events(kind text not null, key text not null, at timestamptz not null default now());
create index on game.events(kind, key, at);
create table game.admin_codes(code_hash bytea primary key, uses_left int not null, expires_at timestamptz not null);
create table game.config(id boolean primary key default true check (id), salt text not null default encode(extensions.gen_random_bytes(24),'hex'));
insert into game.config default values;
alter table game.players enable row level security; alter table game.photos enable row level security;
alter table game.plays enable row level security; alter table game.reports enable row level security;
alter table game.events enable row level security; alter table game.admin_codes enable row level security;
alter table game.config enable row level security;

create function game.hash(t text) returns bytea language sql immutable set search_path='' as $$ select extensions.digest(t,'sha256') $$;

create function game.ip() returns text language sql stable security definer set search_path='' as $$
  select encode(game.hash((select salt from game.config)||coalesce(h->>'cf-connecting-ip', split_part(h->>'x-forwarded-for',',',1),'none')),'hex')
  from (select coalesce(nullif(current_setting('request.headers',true),''),'{}')::json h) x $$;

create function game.limit_to(k text, who text, n int) returns void language plpgsql security definer set search_path='' as $$
begin
  delete from game.events where at < now()-interval '1 day';
  if (select count(*) from game.events where kind=k and key=who) >= n then raise exception 'too_many'; end if;
  insert into game.events(kind,key) values(k,who);
end $$;

create function game.who(token text) returns game.players language plpgsql stable security definer set search_path='' as $$
declare p game.players;
begin
  select * into p from game.players where token_hash=game.hash(token);
  if p.id is null then raise exception 'join_first'; end if;
  if p.blocked then raise exception 'blocked'; end if;
  return p;
end $$;

create function game.norm(s text, is_street boolean) returns text language plpgsql immutable set search_path='' as $$
declare a text; b text;
begin
  a := lower(regexp_replace(normalize(coalesce(s,''),NFD),'[\u0300-\u036f]','','g'));
  a := replace(a,'ß','ss');
  a := btrim(regexp_replace(a,'[\s!-/:-@\[-`{-~’‘“”–—·,。、()]+',' ','g'));
  if is_street then
    b := regexp_replace(a,'\m(street|st|road|rd|avenue|ave|av|lane|ln|drive|dr|boulevard|blvd|bd|rue|calle|via|strasse|way|place|pl|square|sq|the|de|des|la|le)\M',' ','g');
    b := regexp_replace(btrim(b),'(大道|大街|路|街|道|巷)$','');
  else
    b := regexp_replace(regexp_replace(a,'市$',''),' city$','');
  end if;
  b := replace(b,' ','');
  return case when b='' then replace(a,' ','') else b end;
end $$;

create function game.judge(guess text, answer text, is_street boolean) returns int language plpgsql immutable set search_path='' as $$
declare g text := left(game.norm(left(guess,120),is_street),120); a text; part text; d int; n int; best int := 0;
begin
  if g='' then return 0; end if;
  foreach part in array string_to_array(answer,'/') loop
    a := game.norm(part,is_street); n := char_length(a);
    if n=0 then continue; end if;
    d := extensions.levenshtein(g,a);
    if d <= n/5 then return 2; end if;
    if (n>3 and d <= n*0.4) or (char_length(g)>3 and (position(g in a)>0 or position(a in g)>0)) then best := 1; end if;
  end loop;
  return best;
end $$;

create function game.can_upload(p text) returns boolean language sql stable security definer set search_path='' as $$
  select exists(select 1 from game.photos where path=p and status='new' and created_at>now()-interval '1 hour') $$;

create function game.play_state(me uuid, pid uuid, said text default '') returns json language sql stable security definer set search_path='' as $$
  select json_build_object('stage',coalesce(y.stage,0),'pot',coalesce(y.pot,100),'tries',coalesce(y.tries,3),
    'street_ok',coalesce(y.street_ok,false),'city_ok',coalesce(y.city_ok,false),'done',coalesce(y.done,false),'score',coalesce(y.score,0),
    'has_clue',f.clue<>'','clue',case when y.clue_used or y.done or f.player=me then f.clue end,'said',said,
    'street',case when y.done or f.player=me then f.street end,'city',case when y.done or f.player=me then f.city end,
    'list',case when y.done or f.player=me then (select coalesce(json_agg(json_build_object('name',q.name,'score',q.score,'me',q.id=me)),'[]') from
      (select p.id,p.name,z.score from game.plays z join game.players p on p.id=z.player where z.photo=pid and z.done and not p.blocked order by z.score desc,z.updated_at limit 30) q) end)
  from game.photos f left join game.plays y on y.photo=f.id and y.player=me where f.id=pid $$;

create function public.ws_join(token text, name text) returns void language plpgsql security definer set search_path='' as $$
declare n text := btrim(regexp_replace(coalesce(name,''),'\s+',' ','g'));
begin
  if token is null or char_length(token)<32 or char_length(token)>200 or char_length(n) not between 1 and 24 then raise exception 'bad_input'; end if;
  if exists(select 1 from game.players p where p.token_hash=game.hash(token)) then
    perform game.who(token); update game.players p set name=n where p.token_hash=game.hash(token); return; end if;
  perform game.limit_to('join',game.ip(),20);
  perform game.limit_to('join_all','all',2000);
  insert into game.players(token_hash,name) values(game.hash(token),n);
end $$;

create function public.ws_claim(token text, code text) returns void language plpgsql security definer set search_path='' as $$
declare me game.players := game.who(token);
begin
  perform game.limit_to('claim',game.ip(),20);
  update game.admin_codes c set uses_left=uses_left-1 where c.code_hash=game.hash(code) and uses_left>0 and expires_at>now();
  if found then update game.players set admin=true where id=me.id; end if;
end $$;

create function public.ws_home(token text) returns json language plpgsql stable security definer set search_path='' as $$
declare me game.players;
begin
  select * into me from game.players p where p.token_hash=game.hash(token) and not p.blocked;
  return json_build_object(
    'me',case when me.id is not null then json_build_object('name',me.name,'admin',me.admin) end,
    'mine',(select coalesce(json_agg(q),'[]') from (select f.id,f.path,f.w,f.h,f.fx,f.fy,f.status,f.street,f.city,
        (select count(*) from game.plays z where z.photo=f.id and z.done) guesses
        from game.photos f where f.player=me.id and f.status in ('held','pending','live') order by f.created_at desc limit 100) q),
    'photos',(select coalesce(json_agg(q),'[]') from (select f.id,f.path,f.w,f.h,f.fx,f.fy,p.name "from",coalesce(y.done,false) done,y.score
        from game.photos f join game.players p on p.id=f.player left join game.plays y on y.photo=f.id and y.player=me.id
        where f.status='live' and not p.blocked and f.player is distinct from me.id order by coalesce(y.done,false),f.created_at desc limit 60) q),
    'board',(select coalesce(json_agg(q),'[]') from (select p.name,sum(z.score) score,p.id is not distinct from me.id me from game.plays z join game.players p on p.id=z.player
        where z.done and not p.blocked group by p.id having sum(z.score)>0 order by 2 desc limit 10) q),
    'review',case when me.admin then (select coalesce(json_agg(q),'[]') from (select f.id,f.path,f.w,f.h,f.fx,f.fy,f.street,f.city,f.clue,p.name "from",
        (select count(*) from game.reports r where r.photo=f.id) reports
        from game.photos f join game.players p on p.id=f.player where f.status='pending' order by f.created_at limit 50) q) end);
end $$;

create function public.ws_add(token text, street text, city text, clue text, w int, h int, fx real, fy real) returns json language plpgsql security definer set search_path='' as $$
declare me game.players := game.who(token); r game.photos;
begin
  if not me.admin then perform game.limit_to('photo',me.id::text,10); perform game.limit_to('photo_ip',game.ip(),20); end if;
  if (select count(*) from game.photos f where f.status<>'removed')>=1400 or (not me.admin and (select count(*) from game.photos f where f.status in ('pending','new'))>=300) then raise exception 'full'; end if;
  insert into game.photos(player,street,city,clue,w,h,fx,fy) values(me.id,btrim(ws_add.street),btrim(ws_add.city),btrim(coalesce(ws_add.clue,'')),ws_add.w,ws_add.h,ws_add.fx,ws_add.fy) returning * into r;
  return json_build_object('id',r.id,'path',r.path);
end $$;

create function public.ws_ready(token text, photo uuid, hold boolean) returns text language plpgsql security definer set search_path='' as $$
declare me game.players := game.who(token); s text;
begin
  update game.photos f set status=case when hold then 'held' when me.admin then 'live' else 'pending' end
  where f.id=photo and f.player=me.id and f.status in ('new','held') and exists(select 1 from storage.objects o where o.bucket_id='street-photos' and o.name=f.path)
  returning f.status into s;
  if s is null then raise exception 'not_found'; end if;
  return s;
end $$;

create function public.ws_play(token text, photo uuid, action text, street text default '', city text default '') returns json language plpgsql security definer set search_path='' as $$
declare me game.players := game.who(token); f game.photos; y game.plays; s int; c int; note text := '';
begin
  select * into f from game.photos x where x.id=ws_play.photo and (x.status='live' or x.player=me.id) and x.status<>'removed';
  if f.id is null then raise exception 'not_found'; end if;
  if f.player=me.id or action='look' then return game.play_state(me.id,f.id); end if;
  insert into game.plays(photo,player) values(f.id,me.id) on conflict do nothing;
  select * into y from game.plays x where x.photo=f.id and x.player=me.id for update;
  if not y.done then
    if action='back' and y.stage<2 then y.stage:=y.stage+1; y.pot:=greatest(10,y.pot-20);
    elsif action='clue' and not y.clue_used and f.clue<>'' then y.clue_used:=true; y.pot:=greatest(10,y.pot-10);
    elsif action='answer' then y.done:=true;
    elsif action='guess' then
      s:=case when y.street_ok then 2 else game.judge(ws_play.street,f.street,true) end; c:=case when y.city_ok then 2 else game.judge(ws_play.city,f.city,false) end;
      y.street_ok:=s=2; y.city_ok:=c=2;
      if s=2 and c=2 then y.done:=true;
      else y.tries:=y.tries-1; if y.tries<=0 then y.done:=true; else y.pot:=greatest(10,y.pot-15); end if; end if;
      note:=case when s=2 then 'street' when c=2 and s=1 then 'city_close' when c=2 then 'city' when s=1 or c=1 then 'close' else 'no' end;
    end if;
    if y.done then y.score:=round(y.pot*((case when y.street_ok then .6 else 0 end)+(case when y.city_ok then .4 else 0 end))); end if;
    update game.plays x set stage=y.stage,pot=y.pot,tries=y.tries,clue_used=y.clue_used,street_ok=y.street_ok,city_ok=y.city_ok,done=y.done,score=y.score,updated_at=now() where x.photo=f.id and x.player=me.id;
  end if;
  return game.play_state(me.id,f.id,note);
end $$;

create function public.ws_report(token text, photo uuid) returns void language plpgsql security definer set search_path='' as $$
declare me game.players := game.who(token);
begin
  perform game.limit_to('report',game.ip(),20);
  if not exists(select 1 from game.photos f where f.id=ws_report.photo and f.status='live') then return; end if;
  insert into game.reports values(ws_report.photo,me.id) on conflict do nothing;
  update game.photos f set status='pending' where f.id=ws_report.photo and f.status='live' and (select count(*) from game.reports r where r.photo=f.id)>=2;
end $$;

create function public.ws_remove(token text, photo uuid) returns void language plpgsql security definer set search_path='' as $$
declare me game.players := game.who(token);
begin update game.photos f set status='removed' where f.id=ws_remove.photo and (f.player=me.id or me.admin); end $$;

create function public.ws_review(token text, photo uuid, action text) returns void language plpgsql security definer set search_path='' as $$
declare me game.players := game.who(token); owner uuid;
begin
  if not me.admin then raise exception 'not_allowed'; end if;
  select f.player into owner from game.photos f where f.id=ws_review.photo;
  if action='approve' then
    update game.photos f set status='live' where f.id=ws_review.photo and f.status='pending'; delete from game.reports r where r.photo=ws_review.photo;
  elsif action='remove' then update game.photos f set status='removed' where f.id=ws_review.photo;
  elsif action='block' and not exists(select 1 from game.players p where p.id=owner and p.admin) then
    update game.players p set blocked=true where p.id=owner; update game.photos f set status='removed' where f.player=owner;
  end if;
end $$;

-- used only by the clean-up function, which runs with the service role
create function public.ws_trash(gone text[] default null) returns setof text language plpgsql security definer set search_path='' as $$
begin
  if gone is not null then delete from game.photos f where f.path=any(gone) and (f.status='removed' or (f.status='new' and f.created_at<now()-interval '1 day')); return; end if;
  return query select f.path from game.photos f where f.status='removed' or (f.status='new' and f.created_at<now()-interval '1 day') limit 500;
end $$;

revoke all on all functions in schema game from public, anon, authenticated;
revoke all on function public.ws_join, public.ws_claim, public.ws_home, public.ws_add, public.ws_ready, public.ws_play, public.ws_report, public.ws_remove, public.ws_review, public.ws_trash from public, anon, authenticated;
grant execute on function public.ws_join, public.ws_claim, public.ws_home, public.ws_add, public.ws_ready, public.ws_play, public.ws_report, public.ws_remove, public.ws_review to anon;
grant execute on function public.ws_trash to service_role;
grant usage on schema game to anon;
grant execute on function game.can_upload to anon;

insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types) values('street-photos','street-photos',true,716800,array['image/jpeg']);
create policy "upload a photo the game is waiting for" on storage.objects for insert to anon with check (bucket_id='street-photos' and game.can_upload(name));
