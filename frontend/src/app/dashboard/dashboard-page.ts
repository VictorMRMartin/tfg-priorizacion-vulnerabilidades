import { Component, computed, inject, signal } from '@angular/core';
import { DecimalPipe } from '@angular/common';
import { takeUntilDestroyed, toObservable } from '@angular/core/rxjs-interop';
import { RouterLink } from '@angular/router';
import { MatProgressBarModule } from '@angular/material/progress-bar';
import { catchError, debounceTime, of, switchMap, tap } from 'rxjs';

import { RankedRow, StrategyId } from '../panel/panel-api';
import { CvssBadge, KevBadge } from '../shared/badges';
import { ResolutionBar, ResolutionState, ResolveButton } from '../shared/resolutions';
import { ScenarioState } from '../shared/scenario-state';
import { COMPARED } from '../shared/strategy-comparison';
import { DashboardApi, DashboardView } from './dashboard-api';
import { ResolutionHistory } from './resolution-history';

/** As in the panel (RF-30) */
const DEFAULT_TARGET_LEVEL = 5;

/**
 * S2-2 Cuadro de mandos (RF-36): for the catalogue of the top bar, the indicators (CVEs in KEV on day T, above the
 * target level of S3 and with the shortest deadline of S5), the first 10 CVEs of all six strategies combined by
 * reciprocal rank fusion, and the first 10 of each one in columns. Each CVE leads to its detail; pointing at one marks
 * it everywhere on the page. Marking one as resolved works everything out again without it and
 * adds it to the history (S3-2).
 */
@Component({
  selector: 'app-dashboard-page',
  imports: [DecimalPipe, RouterLink, MatProgressBarModule, CvssBadge, KevBadge, ResolutionBar, ResolutionHistory, ResolveButton],
  template: `
    <h2>Cuadro de mandos de «{{ state.current()?.name ?? state.code() }}»</h2>
    <p class="hint">
      Las CVE más urgentes el día T ({{ view()?.referenceDate ?? state.current()?.referenceDate }}) según cada estrategia,
      con sus parámetros por defecto, y según las seis a la vez. Pulsa una CVE para ver de dónde sale; al pasar el cursor
      por una se marca en toda la página.
    </p>
    <app-resolution-bar />
    <app-resolution-history />
    <mat-progress-bar mode="indeterminate" [style.visibility]="loading() ? 'visible' : 'hidden'" />
    @if (error(); as e) {
      <p class="error">{{ e }}</p>
    }

    @if (view(); as v) {
      <section class="indicators">
        <div class="indicator" title="CVE del catálogo publicadas antes de T y sin resolver">
          <span class="value">{{ v.indicators.cves }}</span>
          <span class="label">pendientes</span>
        </div>
        <div class="indicator" [class.alert]="v.indicators.inKev > 0" title="CISA sabía el día T que se estaban explotando">
          <span class="value">{{ v.indicators.inKev }}</span>
          <span class="label">en KEV el día T</span>
        </div>
        <div class="indicator" [class.alert]="v.indicators.aboveTarget > 0"
          title="Por encima del nivel de riesgo objetivo en S3 (riesgo MARISMA)">
          <span class="value">{{ v.indicators.aboveTarget }}</span>
          <label class="label">
            sobre el nivel {{ targetLevel() }} en S3 (riesgo MARISMA)
            <input type="range" min="1" max="10" step="1" aria-label="Nivel de riesgo objetivo" [value]="targetLevel()"
              (input)="targetLevel.set(+$any($event.target).value)" />
          </label>
        </div>
        <div class="indicator" [class.alert]="v.indicators.withShortestDeadline > 0 && urgentDeadline()"
          title="Las que tienen el plazo más corto de S5 (BOD 26-04)">
          <span class="value">{{ v.indicators.withShortestDeadline }}</span>
          <span class="label">
            @if (v.indicators.shortestDeadline; as d) {
              con plazo de <b>{{ d }}</b> en S5 (BOD 26-04)
            } @else {
              con plazo en S5 (BOD 26-04)
            }
          </span>
        </div>
      </section>

      <h3>Las 10 primeras con las seis estrategias a la vez</h3>
      <p class="hint">
        Fusión de rangos recíprocos (RRF): cada estrategia suma 1 / (60 + puesto) a la CVE, todas con el mismo peso, y
        la que no puede puntuarla no suma nada. «En top 10» dice en cuántas de las seis está entre las 10 primeras.
      </p>
      <div class="card">
        <table class="combined">
          <thead>
            <tr>
              <th><span class="cdk-visually-hidden">Resuelta</span></th>
              <th class="num">Puesto</th>
              <th>CVE</th>
              <th class="num" title="Suma de 1 / (60 + puesto) en cada estrategia">RRF</th>
              <th class="num">En top 10</th>
              @for (s of strategies; track s) {
                <th class="num strategy" [title]="s + ' (' + names[s] + ')'">{{ s }}</th>
              }
              <th>CVSS</th>
              <th class="num">EPSS</th>
              <th>KEV</th>
              <th>Servicios</th>
            </tr>
          </thead>
          <tbody>
            @for (r of v.combined; track r.cve) {
              <tr [class.hl]="r.cve === hovered()" (mouseenter)="hovered.set(r.cve)" (mouseleave)="hovered.set(null)">
                <td class="check"><app-resolve [cve]="r.cve" /></td>
                <td class="num">{{ r.position }}</td>
                <td class="nowrap"><a [routerLink]="['/vulnerabilidades', r.cve]">{{ r.cve }}</a></td>
                <td class="num">{{ r.score | number: '1.4-4' }}</td>
                <td class="num"><span class="in-top" [class.all]="r.inTop === strategies.length">{{ r.inTop }} de 6</span></td>
                @for (s of strategies; track s) {
                  <td class="num strategy">
                    @if (r.positions[s]; as p) {
                      <span [class.top]="p <= 10">{{ p }}</span>
                    } @else {
                      <span class="muted" [title]="'Sin datos para ' + s">—</span>
                    }
                  </td>
                }
                <td><app-cvss [score]="r.cvss" /></td>
                <td class="num nowrap">
                  @if (r.epss != null) {
                    {{ r.epss * 100 | number: '1.2-2' }} %
                  } @else {
                    <span class="muted">—</span>
                  }
                </td>
                <td><app-kev [since]="r.inKevSince" [atT]="kevAtT(r.inKevSince)" /></td>
                <td class="nowrap">
                  @for (s of r.services; track s) {
                    <span class="tag">{{ s }}</span>
                  }
                </td>
              </tr>
            } @empty {
              <tr><td [attr.colspan]="9 + strategies.length" class="muted">No queda ninguna CVE pendiente.</td></tr>
            }
          </tbody>
        </table>
      </div>

      <h3>Las 10 primeras de cada estrategia</h3>
      <p class="hint">
        Sin las CVE que la estrategia no puede puntuar (por ejemplo, sin CVSS en S1). En S4 y S5, la acción o el plazo;
        «aprox.»: NVD no trae los puntos de CISA y salen de KEV y del CVSS.
      </p>
      <section class="columns">
        @for (c of v.columns; track c.strategy) {
          <div class="card column">
            <h4>{{ c.strategy }} <span class="muted">({{ c.strategyName }})</span></h4>
            <ol>
              @for (r of c.cves; track r.cve) {
                <li [class.hl]="r.cve === hovered()" (mouseenter)="hovered.set(r.cve)" (mouseleave)="hovered.set(null)">
                  <span class="pos">{{ r.position }}</span>
                  <a [routerLink]="['/vulnerabilidades', r.cve]">{{ r.cve }}</a>
                  <span class="value" [title]="titleOf(c.strategy, r)">
                    {{ valueOf(c.strategy, r) }}
                    @if (r.approximated) {
                      <span class="approx">aprox.</span>
                    }
                  </span>
                </li>
              } @empty {
                <li class="muted">Ninguna CVE con datos para {{ c.strategy }}.</li>
              }
            </ol>
          </div>
        }
      </section>
    }
  `,
  styles: `
    h3 { margin: 24px 0 4px; }
    .indicators { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; margin: 8px 0; }
    .indicator {
      display: flex; align-items: center; gap: 10px; min-height: 40px; padding: 6px 12px; border-radius: 8px;
      background: #fff; border-left: 4px solid #9fb3c8; box-shadow: 0 1px 3px rgb(0 0 0 / 10%);
    }
    .indicator.alert { border-left-color: #c0392b; }
    .indicator .value { font-size: 22px; font-weight: 600; }
    .indicator .label { flex: 1; color: #444; font-size: 13px; line-height: 1.3; }
    .indicator input { display: block; width: 100%; height: 14px; margin: 2px 0 0; }
    .card { background: #fff; border-radius: 8px; box-shadow: 0 1px 3px rgb(0 0 0 / 10%); overflow-x: auto; }
    table.combined { width: 100%; border-collapse: collapse; font-size: 14px; }
    table.combined th, table.combined td { padding: 6px 10px; border-bottom: 1px solid #e6e6e6; text-align: left; }
    table.combined th { background: #f4f6f8; font-weight: 600; }
    table.combined th.num, table.combined td.num { text-align: right; }
    table.combined td.check { width: 32px; padding: 0 0 0 6px; }
    .in-top { padding: 1px 6px; border-radius: 4px; background: #eef1f4; white-space: nowrap; }
    .in-top.all { background: #fde2e1; font-weight: 600; }
    .columns { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 16px; }
    .column { padding: 8px 12px 12px; }
    .column h4 { margin: 4px 0 8px; }
    .column ol { list-style: none; margin: 0; padding: 0; }
    .column li {
      display: grid; grid-template-columns: 24px auto 1fr; gap: 8px; align-items: baseline; padding: 4px 6px;
      border-radius: 4px; font-size: 14px;
    }
    .column li .pos { color: #777; text-align: right; font-variant-numeric: tabular-nums; }
    .column li .value { text-align: right; white-space: nowrap; font-variant-numeric: tabular-nums; }
    .hl, .hl td { background: #fff3c4; }
    .approx {
      margin-left: 4px; padding: 0 4px; border: 1px solid #c9a227; border-radius: 4px; color: #8a5a00; font-size: 11px;
    }
    @media (max-width: 1300px) {
      .columns { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    }
    @media (max-width: 800px) {
      .indicators { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    }
  `,
})
export class DashboardPage {
  protected readonly state = inject(ScenarioState);
  private readonly api = inject(DashboardApi);
  private readonly resolutions = inject(ResolutionState);

  protected readonly strategies: StrategyId[] = COMPARED;
  protected readonly names: Record<StrategyId, string> = {
    S1: 'gravedad, CVSS',
    S2: 'CVSS × EPSS',
    S3: 'riesgo MARISMA',
    S4: 'SSVC',
    S5: 'BOD 26-04',
    S6: 'solo EPSS',
  };

  protected readonly targetLevel = signal(DEFAULT_TARGET_LEVEL);
  protected readonly view = signal<DashboardView | null>(null);
  protected readonly loading = signal(false);
  protected readonly error = signal<string | null>(null);
  /** The CVE under the cursor, marked in the combined table and in every column */
  protected readonly hovered = signal<string | null>(null);

  /** The two shortest deadlines of BOD 26-04 are 3 days */
  protected readonly urgentDeadline = computed(() => this.view()?.indicators.shortestDeadline?.startsWith('3 días') ?? false);

  constructor() {
    // Again when the catalogue, the target level or a resolved CVE changes (short wait for the slider)
    toObservable(
      computed(() => ({
        scenario: this.state.code(),
        level: this.targetLevel(),
        change: this.resolutions.version(),
      })),
    )
      .pipe(
        debounceTime(200),
        tap(() => this.loading.set(true)),
        switchMap(({ scenario, level }) =>
          this.api.dashboard(scenario, level).pipe(
            catchError((e) => {
              this.error.set(`No se pudo calcular el cuadro de mandos (${e.status ?? ''} ${e.error?.message ?? e.message})`);
              return of(null);
            }),
          ),
        ),
        takeUntilDestroyed(),
      )
      .subscribe((view) => {
        this.loading.set(false);
        if (view) {
          this.error.set(null);
          // Another catalogue: nothing of the one before stays marked
          if (view.scenario !== this.view()?.scenario) {
            this.hovered.set(null);
          }
          this.view.set(view);
        }
      });
  }

  /** In KEV already on day T, so it counts in the order */
  protected kevAtT(since: string | null): boolean {
    const t = this.view()?.referenceDate;
    return since != null && t != null && since <= t;
  }

  /** What each column shows next to the CVE: its score in the strategy's own scale, or its action or deadline. */
  protected valueOf(strategy: StrategyId, r: RankedRow): string {
    if (r.label) {
      return r.label;
    }
    const score = r.score ?? 0;
    switch (strategy) {
      case 'S1':
        return score.toFixed(1);
      case 'S2':
        return score.toFixed(2);
      case 'S3':
        return `${score.toFixed(1)} · nivel ${r.level}`;
      case 'S6':
        return `${(score * 100).toFixed(2)} %`;
      default:
        return score.toFixed(3);
    }
  }

  protected titleOf(strategy: StrategyId, r: RankedRow): string {
    const extra = r.approximated ? ' (puntos de CISA aproximados)' : '';
    return `${strategy} (${this.names[strategy]}): puntuación ${r.score}${extra}`;
  }
}
