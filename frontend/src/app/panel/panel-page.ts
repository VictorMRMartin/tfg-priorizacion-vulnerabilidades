import { Component, DestroyRef, computed, inject, signal } from '@angular/core';
import { DecimalPipe } from '@angular/common';
import { takeUntilDestroyed, toObservable, toSignal } from '@angular/core/rxjs-interop';
import { catchError, debounceTime, map, of, switchMap, tap } from 'rxjs';

import {
  ControlId,
  Exposure,
  MageritLevel,
  PanelApi,
  RankingParameters,
  RankingView,
  ServiceControlsView,
  ServiceView,
  StrategyId,
} from './panel-api';

/** Defaults of the backend: decisions D4 (exposure), D5 (8.8 calculated) and D8 (the worst dimension). */
const DEFAULTS: RankingParameters = {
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

const DEFAULT_TARGET_LEVEL = 5;

/** How a CVE moved with the last change: places up (+) or down (-), or new in the list. */
type Move = number | 'new';

/**
 * S1-10 Panel de parámetros: the order of the CVEs of a scenario with one strategy, worked out again each time a
 * parameter changes (RF-14, RF-18), with the target level and how many CVEs stay above it (RF-30). The value of the
 * services and the coverage of the controls are saved in the scenario.
 */
@Component({
  selector: 'app-panel-page',
  imports: [DecimalPipe],
  templateUrl: './panel-page.html',
  styleUrl: './panel-page.css',
})
export class PanelPage {
  private readonly api = inject(PanelApi);
  private readonly destroyRef = inject(DestroyRef);

  protected readonly strategies: { id: StrategyId; name: string; hint: string }[] = [
    { id: 'S1', name: 'gravedad, CVSS', hint: 'El CVSS base de cada CVE, de mayor a menor.' },
    { id: 'S2', name: 'CVSS × EPSS', hint: 'La gravedad por la probabilidad de que la CVE se explote en 30 días.' },
    {
      id: 'S3',
      name: 'riesgo MARISMA',
      hint:
        'Valor del servicio × probabilidad (EPSS, o 100 % si está en KEV) × vulnerabilidad (exposición y ' +
        'controles), de 1 a 500. Una CVE en varios servicios cuenta con el mayor.',
    },
    {
      id: 'S6',
      name: 'solo EPSS',
      hint: 'Solo la probabilidad de que la CVE se explote en 30 días, sin su gravedad: compárala con S2 para ver cuánto aporta el CVSS.',
    },
  ];
  /** How many decimals the score of each strategy shows: CVSS and MARISMA risk with 1, the products and EPSS with more. */
  protected readonly scoreFormat: Record<StrategyId, string> = {
    S1: '1.1-1',
    S2: '1.3-3',
    S3: '1.1-1',
    S6: '1.3-5',
  };
  protected readonly levels: { value: MageritLevel; label: string }[] = [
    { value: 'VERY_LOW', label: 'MB' },
    { value: 'LOW', label: 'B' },
    { value: 'MEDIUM', label: 'M' },
    { value: 'HIGH', label: 'A' },
    { value: 'VERY_HIGH', label: 'MA' },
  ];
  protected readonly exposures: { value: Exposure; label: string }[] = [
    { value: 'DMZ', label: 'DMZ / Internet' },
    { value: 'LAN', label: 'LAN' },
    { value: 'ISOLATED', label: 'Aislado' },
  ];
  /** The criticality of a service as the backend sends it, in Spanish. */
  protected readonly criticalities: Record<string, string> = {
    CRITICAL: 'Crítica',
    HIGH: 'Alta',
    MEDIUM: 'Media',
    LOW: 'Baja',
  };

  /** The scenarios with data, each with its own T. */
  protected readonly scenarios = toSignal(
    this.api.scenarios().pipe(
      map((assets) => [...new Map(assets.map((a) => [a.scenario, a.referenceDate])).entries()]),
      map((entries) => entries.map(([code, referenceDate]) => ({ code, referenceDate }))),
      catchError(() => of([])),
    ),
    { initialValue: [] },
  );
  protected readonly catalogue = toSignal(this.api.controlCatalogue().pipe(catchError(() => of([]))), {
    initialValue: [],
  });

  protected readonly scenario = signal('pyme');
  protected readonly params = signal<RankingParameters>({ ...DEFAULTS });
  protected readonly targetLevel = signal(DEFAULT_TARGET_LEVEL);
  /** Goes up after a change saved in the backend (a valuation, a coverage), so the order is worked out again. */
  private readonly saved = signal(0);

  protected readonly ranking = signal<RankingView | null>(null);
  protected readonly loading = signal(false);
  protected readonly error = signal<string | null>(null);
  protected readonly moves = signal(new Map<string, Move>());

  protected readonly services = signal<ServiceView[]>([]);
  protected readonly controls = signal<ServiceControlsView[]>([]);

  protected readonly isS3 = computed(() => this.params().strategy === 'S3');
  protected readonly currentStrategy = computed(
    () => this.strategies.find((s) => s.id === this.params().strategy) ?? this.strategies[0],
  );
  protected readonly rows = computed(() => this.ranking()?.cves ?? []);
  protected readonly aboveTarget = computed(
    () => this.rows().filter((r) => r.level != null && r.level > this.targetLevel()).length,
  );
  protected readonly serviceNames = computed(() => new Map(this.services().map((s) => [s.code, s.name])));

  constructor() {
    // The order: again each time the scenario, a parameter or something saved changes (short wait for sliders)
    toObservable(computed(() => ({ scenario: this.scenario(), params: this.params(), saved: this.saved() })))
      .pipe(
        debounceTime(150),
        tap(() => this.loading.set(true)),
        switchMap(({ scenario, params }) =>
          this.api.ranking(scenario, params).pipe(
            catchError((e) => {
              this.error.set(`No se pudo calcular el orden (${e.status ?? ''} ${e.error?.detail ?? e.message})`);
              return of(null);
            }),
          ),
        ),
        takeUntilDestroyed(this.destroyRef),
      )
      .subscribe((view) => {
        this.loading.set(false);
        if (view) {
          this.error.set(null);
          this.moves.set(this.movesFrom(this.ranking(), view));
          this.ranking.set(view);
        }
      });

    toObservable(computed(() => ({ scenario: this.scenario(), saved: this.saved() })))
      .pipe(
        switchMap(({ scenario }) => this.api.services(scenario).pipe(catchError(() => of([])))),
        takeUntilDestroyed(this.destroyRef),
      )
      .subscribe((services) => this.services.set(services));

    toObservable(computed(() => ({ scenario: this.scenario(), mode: this.params().mode, saved: this.saved() })))
      .pipe(
        switchMap(({ scenario, mode }) => this.api.controls(scenario, mode).pipe(catchError(() => of([])))),
        takeUntilDestroyed(this.destroyRef),
      )
      .subscribe((controls) => this.controls.set(controls));
  }

  protected set<K extends keyof RankingParameters>(key: K, value: RankingParameters[K]): void {
    this.params.update((p) => ({ ...p, [key]: value }));
  }

  protected setNumber(key: keyof RankingParameters, text: string, min: number, max: number): void {
    const value = Number(text);
    if (text !== '' && !Number.isNaN(value)) {
      this.set(key, Math.min(max, Math.max(min, value)) as never);
    }
  }

  protected setDate(text: string): void {
    this.set('date', text || null);
  }

  protected changeScenario(code: string): void {
    this.ranking.set(null);
    this.scenario.set(code);
    this.params.update((p) => ({ ...p, date: null }));
  }

  /** Back to the backend's defaults; the strategy, the scenario and what is saved in it stay. */
  protected reset(): void {
    this.params.update((p) => ({ ...DEFAULTS, strategy: p.strategy }));
    this.targetLevel.set(DEFAULT_TARGET_LEVEL);
  }

  protected revalue(service: ServiceView, field: 'confidentiality' | 'integrity' | 'availability' | 'exposure', value: string): void {
    const changed = { ...service, [field]: value } as ServiceView;
    this.api.revalue(this.scenario(), changed).subscribe({
      next: () => this.saved.update((n) => n + 1),
      error: () => this.error.set(`No se pudo guardar el valor de ${service.code}`),
    });
  }

  protected declare(service: string, control: ControlId, text: string): void {
    const coverage = Math.round(Number(text));
    if (text === '' || Number.isNaN(coverage)) {
      return;
    }
    const clamped = Math.min(100, Math.max(0, coverage));
    this.api.declareCoverage(this.scenario(), service, control, clamped, this.params().mode).subscribe({
      next: () => this.saved.update((n) => n + 1),
      error: () => this.error.set(`No se pudo guardar la cobertura de ${service}`),
    });
  }

  protected controlTitle(control: ControlId): string {
    const c = this.catalogue().find((x) => x.control === control);
    if (!c) {
      return '';
    }
    const threats = c.threats.map((t) => t.code).join(', ');
    return `${c.label}. Frena ${threats}.${c.onlyWhen ? ' Solo cuenta si: ' + c.onlyWhen + '.' : ''}`;
  }

  protected moveOf(cve: string): Move | undefined {
    return this.moves().get(cve);
  }

  /** Each CVE's move from the order shown before; nothing on the first order of a scenario. */
  private movesFrom(before: RankingView | null, after: RankingView): Map<string, Move> {
    const moves = new Map<string, Move>();
    if (!before || before.scenario !== after.scenario) {
      return moves;
    }
    const previous = new Map(before.cves.map((r) => [r.cve, r.position]));
    for (const row of after.cves) {
      const was = previous.get(row.cve);
      moves.set(row.cve, was === undefined ? 'new' : was - row.position);
    }
    return moves;
  }
}
