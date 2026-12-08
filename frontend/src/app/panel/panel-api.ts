import { Injectable, inject } from '@angular/core';
import { HttpClient, HttpParams } from '@angular/common/http';
import { Observable } from 'rxjs';

/** S1 (gravedad, CVSS), S2 (CVSS × EPSS), S3 (riesgo MARISMA) or S6 (solo EPSS). */
export type StrategyId = 'S1' | 'S2' | 'S3' | 'S6';
export type RiskView = 'RESIDUAL' | 'PURE';
export type VulnerabilityManagementMode = 'CALCULATED' | 'DECLARED';
export type Aggregation = 'MAX' | 'WEIGHTED_SUM';
export type MageritLevel = 'VERY_LOW' | 'LOW' | 'MEDIUM' | 'HIGH' | 'VERY_HIGH';
export type Exposure = 'DMZ' | 'LAN' | 'ISOLATED';
export type ControlId =
  | 'VULNERABILITY_MANAGEMENT'
  | 'NETWORK_SEGREGATION'
  | 'SECURE_AUTHENTICATION'
  | 'WEB_APPLICATION_FIREWALL';

/** What GET /api/ranking takes besides the scenario: the strategy, day T and the parameters of S3. */
export interface RankingParameters {
  strategy: StrategyId;
  /** YYYY-MM-DD; null = the scenario's own T */
  date: string | null;
  risk: RiskView;
  mode: VulnerabilityManagementMode;
  aggregation: Aggregation;
  weightC: number;
  weightI: number;
  weightA: number;
  exposureDmz: number;
  exposureLan: number;
  exposureIsolated: number;
}

/** Defaults of the backend: decisions D4 (exposure), D5 (8.8 calculated) and D8 (the worst dimension). */
export const DEFAULT_PARAMETERS: RankingParameters = {
  strategy: 'S3',
  date: null,
  risk: 'RESIDUAL',
  mode: 'CALCULATED',
  aggregation: 'MAX',
  weightC: 1,
  weightI: 1,
  weightA: 1,
  exposureDmz: 1,
  exposureLan: 0.5,
  exposureIsolated: 0.1,
};

/** GET /api/ranking (backend web/RankingView) */
export interface RankingView {
  scenario: string;
  strategy: StrategyId;
  strategyName: string;
  referenceDate: string;
  cves: RankedRow[];
}

/** The backend sends null for what a CVE lacks. */
export interface RankedRow {
  position: number;
  cve: string;
  score: number | null;
  /** Only with S3: the MARISMA level, 1 to 10 */
  level: number | null;
  noData: boolean;
  services: string[];
  cvss: number | null;
  epss: number | null;
  inKevSince: string | null;
  published: string;
}

/** GET /api/scenarios/{scenario}/services (backend web/ServiceView) */
export interface ServiceView {
  code: string;
  name: string;
  confidentiality: MageritLevel;
  integrity: MageritLevel;
  availability: MageritLevel;
  exposure: Exposure;
  criticality: string;
  components: string[];
  layers: string[];
}

/** GET /api/scenarios/{scenario}/controls (backend web/ServiceControlsView) */
export interface ServiceControlsView {
  service: string;
  name: string;
  mode: VulnerabilityManagementMode;
  controls: CoverageView[];
}

export interface CoverageView {
  control: ControlId;
  code: string;
  declared: number;
  /** Only for 8.8: computed from the open CVEs; null for the others */
  calculated: number | null;
  effective: number;
}

/** GET /api/controls (backend web/ControlView) */
export interface ControlView {
  control: ControlId;
  code: string;
  label: string;
  threats: { code: string; label: string }[];
  onlyWhen: string | null;
}

/** GET /api/assets: only the scenario and its T are used here, to list the scenarios. */
interface AssetView {
  scenario: string;
  referenceDate: string;
}

/** The calls of the parameter panel (S1-10) to the backend. */
@Injectable({ providedIn: 'root' })
export class PanelApi {
  private readonly http = inject(HttpClient);

  /** The scenarios that have data, from the assets of each one. */
  scenarios(): Observable<AssetView[]> {
    return this.http.get<AssetView[]>('/api/assets');
  }

  ranking(scenario: string, p: RankingParameters): Observable<RankingView> {
    let params = new HttpParams().set('scenario', scenario).set('strategy', p.strategy);
    if (p.date) {
      params = params.set('date', p.date);
    }
    if (p.strategy === 'S3') {
      params = params
        .set('risk', p.risk)
        .set('mode', p.mode)
        .set('aggregation', p.aggregation)
        .set('weightC', p.weightC)
        .set('weightI', p.weightI)
        .set('weightA', p.weightA)
        .set('exposureDmz', p.exposureDmz)
        .set('exposureLan', p.exposureLan)
        .set('exposureIsolated', p.exposureIsolated);
    }
    return this.http.get<RankingView>('/api/ranking', { params });
  }

  services(scenario: string): Observable<ServiceView[]> {
    return this.http.get<ServiceView[]>(`/api/scenarios/${scenario}/services`);
  }

  revalue(scenario: string, service: ServiceView): Observable<ServiceView> {
    const { confidentiality, integrity, availability, exposure } = service;
    return this.http.put<ServiceView>(`/api/scenarios/${scenario}/services/${service.code}/valuation`, {
      confidentiality,
      integrity,
      availability,
      exposure,
    });
  }

  controls(scenario: string, mode: VulnerabilityManagementMode): Observable<ServiceControlsView[]> {
    return this.http.get<ServiceControlsView[]>(`/api/scenarios/${scenario}/controls`, { params: { mode } });
  }

  declareCoverage(
    scenario: string,
    service: string,
    control: ControlId,
    coverage: number,
    mode: VulnerabilityManagementMode,
  ): Observable<ServiceControlsView> {
    return this.http.put<ServiceControlsView>(
      `/api/scenarios/${scenario}/services/${service}/controls`,
      { [control]: coverage },
      { params: { mode } },
    );
  }

  controlCatalogue(): Observable<ControlView[]> {
    return this.http.get<ControlView[]>('/api/controls');
  }
}
