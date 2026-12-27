begin;
update djalka_vpn.servers set agent_hash=encode(sha256(convert_to(repeat('z',64),'UTF8')),'hex');
do $$
declare u uuid:=gen_random_uuid(); ack jsonb;
begin
 perform public.dj2_phone(u,repeat('a',64),6,0,null,false);
 update djalka_vpn.devices set state='active' where id=u;
 perform public.dj2_phone(u,repeat('a',64),6,2,null,false);
 if exists(select from djalka_vpn.devices where applied<>0) then raise exception 'premature'; end if;
 ack:=jsonb_build_array(jsonb_build_object('id',u,'rev',2,'bundle',repeat('t',64)));
 perform public.dj2_agent(repeat('z',64),ack);
 if not exists(select from djalka_vpn.servers where applied is not null) then raise exception 'missing ack'; end if;
 if exists(select from djalka_vpn.devices where published<>2 or applied<>0) then raise exception 'mixed ack';end if;
 perform public.dj2_phone(u,repeat('a',64),6,2,'Trojan',true);
 perform public.dj2_phone(u,repeat('a',64),6,0,null,false);
 if not exists(select from djalka_vpn.devices where applied=2) then raise exception 'lost ack';end if;
 update djalka_vpn.devices set revision=revision+1;
 perform public.dj2_agent(repeat('z',64),ack);
 if exists(select from djalka_vpn.devices where published is not null) then raise exception 'stale ack'; end if;
end $$;
rollback;
