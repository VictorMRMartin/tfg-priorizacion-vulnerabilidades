-- S1-7: the controls the organisation applies to each service, and the components that are web applications.
-- service_control: how much of a control (0-100 %) a service has; a control a service has no row for counts as 0.
-- component.web_application: the WAF only counts on programs that serve web pages or a web API.

create table service_control (
    id         bigint generated always as identity primary key,
    service_id bigint      not null references service (id) on delete cascade,
    control    varchar(40) not null check (control in ('VULNERABILITY_MANAGEMENT', 'NETWORK_SEGREGATION',
                                                       'SECURE_AUTHENTICATION', 'WEB_APPLICATION_FIREWALL')),
    coverage   integer     not null check (coverage between 0 and 100),
    unique (service_id, control)
);

alter table component
    add column web_application boolean not null default false;
