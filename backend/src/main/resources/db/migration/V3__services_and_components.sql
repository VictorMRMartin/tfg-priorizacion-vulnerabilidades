-- S1-6: the sprint 0 asset is split in two, as in MARISMA and MAGERIT.
-- service: what has value for the organisation, with its valuation in C, I and D and its exposure.
-- component: a product at one version (CPE), with its type (a, o, h) and the layer it runs on (a program on a
-- system, the system on the device's firmware, the firmware on the device).
-- The data already loaded is kept: each business function of a scenario becomes one service.

alter table asset rename to component;
alter table finding rename column asset_id to component_id;

alter table component
    add column name           varchar(200),
    add column component_type varchar(20),
    add column runs_on_id     bigint references component (id) on delete set null;

-- cpe:2.3:a:apache:http_server:2.4.58:... -> type APPLICATION, name "http server"
update component
set component_type = case split_part(cpe, ':', 3)
                         when 'a' then 'APPLICATION'
                         when 'o' then 'OS_FIRMWARE'
                         when 'h' then 'HARDWARE'
                     end,
    name           = replace(split_part(cpe, ':', 5), '_', ' ');

alter table component
    alter column name set not null,
    alter column component_type set not null,
    add constraint component_type_check check (component_type in ('APPLICATION', 'OS_FIRMWARE', 'HARDWARE'));

create table service (
    id              bigint generated always as identity primary key,
    scenario_id     bigint       not null references scenario (id) on delete cascade,
    code            varchar(20)  not null,
    name            varchar(200) not null,
    confidentiality varchar(20)  not null check (confidentiality in ('VERY_LOW', 'LOW', 'MEDIUM', 'HIGH', 'VERY_HIGH')),
    integrity       varchar(20)  not null check (integrity in ('VERY_LOW', 'LOW', 'MEDIUM', 'HIGH', 'VERY_HIGH')),
    availability    varchar(20)  not null check (availability in ('VERY_LOW', 'LOW', 'MEDIUM', 'HIGH', 'VERY_HIGH')),
    exposure        varchar(20)  not null check (exposure in ('DMZ', 'LAN', 'ISOLATED')),
    unique (scenario_id, code)
);

-- The components a service uses directly; the layers under them are reached through runs_on_id
create table service_component (
    service_id   bigint not null references service (id) on delete cascade,
    component_id bigint not null references component (id) on delete cascade,
    primary key (service_id, component_id)
);

create index idx_service_component_component on service_component (component_id);

-- Sprint 0 data: one service per business function of each scenario (S01, S02... in the order of their first
-- asset), worth the highest valuation of its assets in each dimension and placed where the most exposed one was
insert into service (scenario_id, code, name, confidentiality, integrity, availability, exposure)
select scenario_id,
       'S' || lpad((row_number() over (partition by scenario_id order by min(code)))::text, 2, '0'),
       business_function,
       (array ['VERY_LOW', 'LOW', 'MEDIUM', 'HIGH', 'VERY_HIGH'])[max(array_position(
               array ['VERY_LOW', 'LOW', 'MEDIUM', 'HIGH', 'VERY_HIGH']::varchar[], confidentiality))],
       (array ['VERY_LOW', 'LOW', 'MEDIUM', 'HIGH', 'VERY_HIGH'])[max(array_position(
               array ['VERY_LOW', 'LOW', 'MEDIUM', 'HIGH', 'VERY_HIGH']::varchar[], integrity))],
       (array ['VERY_LOW', 'LOW', 'MEDIUM', 'HIGH', 'VERY_HIGH'])[max(array_position(
               array ['VERY_LOW', 'LOW', 'MEDIUM', 'HIGH', 'VERY_HIGH']::varchar[], availability))],
       (array ['DMZ', 'LAN', 'ISOLATED'])[min(array_position(array ['DMZ', 'LAN', 'ISOLATED']::varchar[], exposure))]
from component
group by scenario_id, business_function;

insert into service_component (service_id, component_id)
select s.id, c.id
from component c
         join service s on s.scenario_id = c.scenario_id and s.name = c.business_function;

-- The valuation now lives in the service, and the criticality is derived from it
alter table component
    drop column business_function,
    drop column asset_type,
    drop column exposure,
    drop column confidentiality,
    drop column integrity,
    drop column availability,
    drop column criticality;
