import { Injectable, inject } from '@angular/core';
import { HttpClient, HttpParams } from '@angular/common/http';
import { Observable } from 'rxjs';

import { RankedRow, StrategyId } from '../panel/panel-api';

/** GET /api/dashboard (backend web/DashboardView) */
export interface DashboardView {
  scenario: string;
  referenceDate: string;
  targetLevel: number;
  indicators: Indicators;
  columns: Column[];
  combined: CombinedRow[];
}

export interface Indicators {
  /** CVEs of the catalogue, published before T */
  cves: number;
  /** In CISA KEV on day T */
  inKev: number;
  /** With an S3 (riesgo MARISMA) level above the target level */
  aboveTarget: number;
  /** The most urgent S5 (BOD 26-04) deadline any CVE gets; null if S5 could give none */
  shortestDeadline: string | null;
  withShortestDeadline: number;
}

/** The first 10 CVEs of one strategy, without the ones it cannot score. */
export interface Column {
  strategy: StrategyId;
  strategyName: string;
  cves: RankedRow[];
}

/** One CVE of the six orders combined by reciprocal rank fusion. */
export interface CombinedRow {
  position: number;
  cve: string;
  /** The sum of 1 / (60 + position) over the strategies that score it */
  score: number;
  /** In how many of the six top 10s it is */
  inTop: number;
  /** Its position in each strategy; a strategy that cannot score it is missing */
  positions: Partial<Record<StrategyId, number>>;
  cvss: number | null;
  epss: number | null;
  inKevSince: string | null;
  services: string[];
}

/** The call of the dashboard (S2-2) to the backend. */
@Injectable({ providedIn: 'root' })
export class DashboardApi {
  private readonly http = inject(HttpClient);

  dashboard(scenario: string, targetLevel: number): Observable<DashboardView> {
    const params = new HttpParams().set('scenario', scenario).set('targetLevel', targetLevel);
    return this.http.get<DashboardView>('/api/dashboard', { params });
  }
}
