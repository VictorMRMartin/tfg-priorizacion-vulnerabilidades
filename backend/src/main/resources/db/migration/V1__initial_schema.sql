-- First schema: what the sprint 0 proof of concept needs (scenario + assets, CVEs, EPSS, KEV,
-- asset-CVE findings). Later sprints add tables in V2, V3... never by editing this file.

-- Evaluation scenario: generated from a sector template, at reference date T
create table scenario (
    id             bigint generated always as identity primary key,
    code           varchar(50)  not null unique,
    name           varchar(200) not null,
    sector         varchar(100),
    reference_date date         not null,
    seed           bigint,
    created_at     timestamptz  not null default now()
);

-- Asset of a scenario: one business function, one product at one version (CPE)
create table asset (
    id               bigint generated always as identity primary key,
    scenario_id      bigint       not null references scenario (id) on delete cascade,
    code             varchar(20)  not null,
    business_function varchar(200) not null,
    asset_type       varchar(50),
    cpe              varchar(500) not null,
    version          varchar(100),
    version_source   varchar(200),
    exposure         varchar(20)  not null check (exposure in ('DMZ', 'LAN', 'ISOLATED')),
    confidentiality  varchar(20)  not null check (confidentiality in ('VERY_LOW', 'LOW', 'MEDIUM', 'HIGH', 'VERY_HIGH')),
    integrity        varchar(20)  not null check (integrity in ('VERY_LOW', 'LOW', 'MEDIUM', 'HIGH', 'VERY_HIGH')),
    availability     varchar(20)  not null check (availability in ('VERY_LOW', 'LOW', 'MEDIUM', 'HIGH', 'VERY_HIGH')),
    criticality      varchar(20)  not null check (criticality in ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    unique (scenario_id, code)
);

-- CVE from NVD, with the one CVSS score chosen for it (NVD primary > CNA > CISA-ADP)
create table cve (
    id            varchar(30) primary key,
    published     timestamptz not null,
    last_modified timestamptz,
    vuln_status   varchar(50),
    description   text,
    cvss_score    numeric(3, 1),
    cvss_version  varchar(10),
    cvss_vector   varchar(200),
    cvss_source   varchar(100),
    imported_at   timestamptz not null default now()
);

-- EPSS score of a CVE on a given day (no foreign key: EPSS scores CVEs we may not have imported)
create table epss_score (
    cve_id        varchar(30)   not null,
    score_date    date          not null,
    epss          numeric(6, 5) not null,
    percentile    numeric(6, 5) not null,
    model_version varchar(50),
    primary key (cve_id, score_date)
);

-- CISA Known Exploited Vulnerabilities entry
create table kev_entry (
    cve_id               varchar(30) primary key,
    date_added           date        not null,
    vendor_project       varchar(200),
    product              varchar(200),
    vulnerability_name   varchar(500),
    due_date             date,
    known_ransomware_use varchar(20)
);

-- Finding: a CVE that affects an asset
create table finding (
    id       bigint generated always as identity primary key,
    asset_id bigint      not null references asset (id) on delete cascade,
    cve_id   varchar(30) not null references cve (id),
    unique (asset_id, cve_id)
);

create index idx_finding_cve on finding (cve_id);
create index idx_cve_published on cve (published);
