import { Injectable, inject } from '@angular/core';
import { Observable, forkJoin, map, shareReplay } from 'rxjs';

import { DEFAULT_PARAMETERS, PanelApi, RankedRow, StrategyId } from '../panel/panel-api';

/**
 * The strategies compared side by side: S1 (gravedad, CVSS), S2 (CVSS × EPSS), S3 (riesgo MARISMA), S4 (SSVC),
 * S5 (BOD 26-04) and S6 (solo EPSS).
 */
export const COMPARED: StrategyId[] = ['S1', 'S2', 'S3', 'S4', 'S5', 'S6'];

/** Where each strategy puts one CVE. */
export type Placings = Partial<Record<StrategyId, RankedRow>>;

/** The order of every CVE of a catalogue under each strategy, with the parameters by default (S1-18). */
export interface Comparison {
  /** How many CVEs each order has */
  total: number;
  byCve: Map<string, Placings>;
}

/**
 * Asks the backend for the order of a catalogue with S1 to S6 at once and keeps it, so the pages can show where each
 * strategy puts each CVE. The panel forgets it when it saves a change that moves S3, S4 or S5.
 */
@Injectable({ providedIn: 'root' })
export class StrategyComparison {
  private readonly api = inject(PanelApi);
  private readonly cache = new Map<string, Observable<Comparison>>();

  of(scenario: string): Observable<Comparison> {
    let comparison = this.cache.get(scenario);
    if (!comparison) {
      comparison = forkJoin(COMPARED.map((strategy) => this.api.ranking(scenario, { ...DEFAULT_PARAMETERS, strategy }))).pipe(
        map((views) => {
          const byCve = new Map<string, Placings>();
          for (const view of views) {
            for (const row of view.cves) {
              const placings = byCve.get(row.cve) ?? {};
              placings[view.strategy] = row;
              byCve.set(row.cve, placings);
            }
          }
          return { total: views[0]?.cves.length ?? 0, byCve };
        }),
        shareReplay(1),
      );
      this.cache.set(scenario, comparison);
    }
    return comparison;
  }

  /** After a change of the valuation or of a control, the next comparison asks the backend again. */
  forget(scenario: string): void {
    this.cache.delete(scenario);
  }
}

/** How far apart the strategies put a CVE: the highest place minus the lowest. */
export function spread(placings: Placings | undefined): number | null {
  const positions = COMPARED.map((s) => placings?.[s]?.position).filter((p): p is number => p != null);
  return positions.length < 2 ? null : Math.max(...positions) - Math.min(...positions);
}
