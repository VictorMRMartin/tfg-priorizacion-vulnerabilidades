-- S3-2: every time a CVE is marked as resolved in a catalogue or opened again, one row; the last row of a CVE says how
-- it is now. The catalogue goes by its code, with no foreign key: loading it again deletes the scenario row and inserts
-- another one, and what was resolved has to stay.

create table resolution_change (
    id            bigint generated always as identity primary key,
    scenario_code varchar(50) not null,
    cve_id        varchar(30) not null,
    resolved      boolean     not null,
    changed_at    timestamptz not null
);

create index idx_resolution_change_scenario on resolution_change (scenario_code, cve_id);
