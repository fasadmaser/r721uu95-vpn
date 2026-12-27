create schema djalka_vpn;
revoke all on schema djalka_vpn from public, anon, authenticated;
create table djalka_vpn.settings(
 singleton boolean primary key default true check(singleton),
 auto_approve boolean not null default false,
 latest integer not null default 4,
 capacity int not null default 50 check(capacity between 1 and 200)
);
insert into djalka_vpn.settings default values;
create table djalka_vpn.servers(
 name text primary key, address inet not null check(family(address)=4 and masklen(address)=32),
 ports integer[] not null default '{25443,25444,25445}' check(cardinality(ports)=3 and 1024<=all(ports) and 65535>=all(ports)),
 agent_hash text unique check(length(agent_hash)=64),
 seen timestamptz, applied text
);
insert into djalka_vpn.servers(name,address) values('hostkey','140.150.238.70');
create table djalka_vpn.devices(
 id uuid primary key, token_hash text not null,
 state text not null check(state in ('pending','active','revoked')),
 server text not null default 'hostkey' references djalka_vpn.servers(name),
 revision bigint not null default 1, applied bigint not null default 0,
 seen timestamptz not null default now(), app int, protocol text, connected boolean,
 preferred integer not null default 0 check(preferred between 0 and 2),
 bundle jsonb, published bigint
);
alter table djalka_vpn.settings enable row level security;
alter table djalka_vpn.devices enable row level security;
alter table djalka_vpn.servers enable row level security;
revoke all on all tables in schema djalka_vpn from public,anon,authenticated;
create view djalka_vpn.panel with(security_invoker=true) as
 select count(*) over() as total,id,state,server,seen,case when seen < now()-interval '3 minutes' then null else connected end as online,
 protocol,app,revision,published,applied,preferred from djalka_vpn.devices;
create function djalka_vpn.bump() returns trigger language plpgsql set search_path='' as $$
begin
 if new.state is distinct from old.state or new.server<>old.server or new.preferred<>old.preferred or new.revision<>old.revision then
  new.revision:=old.revision+1; new.bundle:=null; new.published:=null;
 end if;
 return new;
end $$;
create trigger changed before update on djalka_vpn.devices for each row execute function djalka_vpn.bump();
create function djalka_vpn.bump_server() returns trigger language plpgsql set search_path='' as $$
begin
 update djalka_vpn.devices set revision=revision+1 where server=new.name;
 return new;
end $$;
create trigger changed after update of address,ports on djalka_vpn.servers for each row execute function djalka_vpn.bump_server();

create function public.dj2_phone(device uuid, secret text, build int, current_rev bigint, transport text, connected_now boolean)
returns jsonb language plpgsql security definer set search_path='' as $$
declare d djalka_vpn.devices; cfg djalka_vpn.settings; h text;
begin
 if device is null or secret is null or length(secret) not between 43 and 100 or build is null then raise exception 'invalid'; end if;
 h:=encode(sha256(convert_to(secret,'UTF8')),'hex');
 select * into cfg from djalka_vpn.settings;
 if not exists(select from djalka_vpn.devices where id=device) then
  perform pg_advisory_xact_lock(721952);
  if (select count(*) from djalka_vpn.devices)>=cfg.capacity then raise exception 'capacity'; end if;
  insert into djalka_vpn.devices(id,token_hash,state) values(device,h,case when cfg.auto_approve then 'active' else 'pending' end) on conflict do nothing;
 end if;
 update djalka_vpn.devices set seen=now(),app=build,protocol=case when transport in ('WireGuard 1','WireGuard 2','VLESS + XHTTP','Trojan','Hysteria2') then transport end,
 connected=connected_now,applied=case when state='active' and current_rev=revision and published=revision and bundle is not null
   then revision else applied end
 where id=device and token_hash=h returning * into d;
 if not found then raise exception 'denied'; end if;
 return jsonb_build_object('state',d.state,'latest',cfg.latest,'revision',d.revision,'preferred',d.preferred,
 'bundle',case when d.state='active' and d.published=d.revision then d.bundle end);
end $$;
create function public.dj2_agent(secret text, ack jsonb default null)
returns jsonb language plpgsql security definer set search_path='' as $$
declare s djalka_vpn.servers; item jsonb; devices jsonb;
begin
 if secret is null or length(secret)<>64 then raise exception 'denied'; end if;
 select * into s from djalka_vpn.servers where agent_hash=encode(sha256(convert_to(secret,'UTF8')),'hex') for update;
 if not found then raise exception 'denied'; end if;
 if ack is not null then
  for item in select value from jsonb_array_elements(ack) loop
   if jsonb_typeof(item->'bundle') is distinct from 'string' or length(item->>'bundle')<40
      or pg_column_size(item)>32768 then raise exception 'invalid bundle'; end if;
   update djalka_vpn.devices set bundle=item->'bundle',published=revision
    where id=(item->>'id')::uuid and revision=(item->>'rev')::bigint and state='active' and server=s.name;
  end loop;
  -- Acknowledgement of publication only. It does not assert phone connectivity.
  if jsonb_array_length(ack)>0 and not exists(
    select from djalka_vpn.devices d where d.server=s.name and d.state='active'
    and (d.published is distinct from d.revision or not exists(
      select from jsonb_array_elements(ack) a where (a->>'id')::uuid=d.id and (a->>'rev')::bigint=d.revision)))
    and jsonb_array_length(ack)=(select count(*) from djalka_vpn.devices where server=s.name and state='active')
  then
   update djalka_vpn.servers set applied=jsonb_build_object('published_at',now(),'count',jsonb_array_length(ack))::text where name=s.name;
  end if;
 end if;
 update djalka_vpn.servers set seen=now() where name=s.name;
 select coalesce(jsonb_agg(jsonb_build_object('id',id,'rev',revision,'confirmed',applied=revision,'hash',token_hash,'preferred',preferred) order by id),'[]'::jsonb)
 into devices from djalka_vpn.devices where state='active' and server=s.name;
 return jsonb_build_object('address',host(s.address),'ports',s.ports,'devices',devices);
end $$;
revoke all on function public.dj2_phone(uuid,text,int,bigint,text,boolean),public.dj2_agent(text,jsonb) from public,authenticated;
grant execute on function public.dj2_phone(uuid,text,int,bigint,text,boolean),public.dj2_agent(text,jsonb) to anon;
revoke execute on all functions in schema djalka_vpn from public,anon,authenticated;
