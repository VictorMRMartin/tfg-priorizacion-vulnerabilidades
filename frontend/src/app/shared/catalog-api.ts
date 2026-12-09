import { Injectable, inject } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable } from 'rxjs';

/** a (program), o (operating system or firmware) or h (device), as the CPE says. */
export type ComponentType = 'APPLICATION' | 'OS_FIRMWARE' | 'HARDWARE';

/** GET /api/scenarios (backend web/ScenarioSummaryView) */
export interface ScenarioSummary {
  code: string;
  name: string;
  sector: string | null;
  referenceDate: string;
  seed: number | null;
  services: number;
  components: number;
  cves: number;
  findings: number;
}

/** GET /api/scenarios/{s}/inventory (backend web/InventoryView) */
export interface InventoryRow {
  code: string;
  name: string;
  type: ComponentType;
  cpe: string;
  vendor: string | null;
  product: string | null;
  version: string | null;
  versionSource: string | null;
  runsOn: string | null;
  device: string;
  webApplication: boolean;
  services: string[];
  cves: number;
  maxCvss: number | null;
  kevAtT: number;
}

/** GET /api/scenarios/{s}/cves (backend web/CveRowView) */
export interface CveRow {
  cve: string;
  published: string;
  cvss: number | null;
  cvssVersion: string | null;
  cvssSource: string | null;
  epss: number | null;
  percentile: number | null;
  epssDate: string | null;
  inKevSince: string | null;
  kevAtT: boolean;
  components: number;
  services: string[];
}

/** GET /api/scenarios/{s}/cves/{cve} (backend web/CveDetailView) */
export interface CveDetail {
  scenario: string;
  referenceDate: string;
  cve: string;
  description: string | null;
  vulnStatus: string | null;
  published: string;
  lastModified: string | null;
  importedAt: string | null;
  cvss: {
    score: number | null;
    version: string | null;
    vector: string | null;
    source: string | null;
    attackVector: string | null;
    privilegesRequired: string | null;
    confidentiality: string | null;
    integrity: string | null;
    availability: string | null;
  };
  ssvc: { exploitation: string | null; automatable: boolean | null; technicalImpact: string | null } | null;
  epss: { score: number; percentile: number; date: string; modelVersion: string | null } | null;
  kev: {
    dateAdded: string;
    atT: boolean;
    source: string;
    vendorProject: string | null;
    product: string | null;
    name: string | null;
    dueDate: string | null;
    knownRansomwareUse: string | null;
  } | null;
  chains: Chain[];
}

/** One component the CVE was found in: its layers from the device up to it, and the services it reaches. */
export interface Chain {
  found: string;
  layers: Layer[];
  services: string[];
}

export interface Layer {
  code: string;
  name: string;
  type: ComponentType;
  cpe: string;
  version: string | null;
  versionSource: string | null;
}

/** The calls of the pages Catálogos, Activos and Vulnerabilidades (S1-18) to the backend. */
@Injectable({ providedIn: 'root' })
export class CatalogApi {
  private readonly http = inject(HttpClient);

  scenarios(): Observable<ScenarioSummary[]> {
    return this.http.get<ScenarioSummary[]>('/api/scenarios');
  }

  inventory(scenario: string): Observable<InventoryRow[]> {
    return this.http.get<InventoryRow[]>(`/api/scenarios/${scenario}/inventory`);
  }

  cves(scenario: string, component?: string | null): Observable<CveRow[]> {
    const params: Record<string, string> = component ? { component } : {};
    return this.http.get<CveRow[]>(`/api/scenarios/${scenario}/cves`, { params });
  }

  cve(scenario: string, cve: string): Observable<CveDetail> {
    return this.http.get<CveDetail>(`/api/scenarios/${scenario}/cves/${cve}`);
  }
}
