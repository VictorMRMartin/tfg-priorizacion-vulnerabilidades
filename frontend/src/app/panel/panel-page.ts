import { Component, DestroyRef, computed, effect, inject, signal, untracked, viewChild } from '@angular/core';
import { DecimalPipe } from '@angular/common';
import { takeUntilDestroyed, toObservable, toSignal } from '@angular/core/rxjs-interop';
import { RouterLink } from '@angular/router';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatInputModule } from '@angular/material/input';
import { MatPaginator, MatPaginatorModule } from '@angular/material/paginator';
import { MatSlideToggleModule } from '@angular/material/slide-toggle';
import { MatSort, MatSortModule } from '@angular/material/sort';
import { MatTableDataSource, MatTableModule } from '@angular/material/table';
import { catchError, debounceTime, of, switchMap, tap } from 'rxjs';

import { CvssBadge, KevBadge } from '../shared/badges';
import { ScenarioState } from '../shared/scenario-state';
import { StrategyComparison } from '../shared/strategy-comparison';
import {
  ControlId,
  DEFAULT_PARAMETERS,
  Exposure,
  MageritLevel,
  PanelApi,
  RankedRow,
  RankingParameters,
  RankingView,
  ServiceControlsView,
  ServiceView,
  StrategyId,
} from './panel-api';

const DEFAULT_TARGET_LEVEL = 5;

/** How a CVE moved with the last change: places up (+) or down (-), or new in the list. */
type Move = number | 'new';

/** What the filter of the order table keeps (S1-18). */
interface Filters {
  text: string;
  onlyAbove: boolean;
}

/**
 * S1-10 Panel de parámetros: the order of the CVEs of a scenario with one strategy, worked out again each time a
 * parameter changes (RF-14, RF-18), with the target level and how many CVEs stay above it (RF-30). The value of the
 * services and the coverage of the controls are saved in the scenario. Since S1-18 the scenario is the one of the
 * top bar and the order is a Material table that can be sorted, filtered and paged.
 */
@Component({
  selector: 'app-panel-page',
  imports: [
    DecimalPipe,
    RouterLink,
    MatFormFieldModule,
    MatInputModule,
    MatPaginatorModule,
    MatSlideToggleModule,
    MatSortModule,
    MatTableModule,
    CvssBadge,
    KevBadge,
  ],
  templateUrl: './panel-page.html',
  styleUrl: './panel-page.css',
})
export class PanelPage {
  private readonly api = inject(PanelApi);
  private readonly state = inject(ScenarioState);
  private readonly comparisons = inject(StrategyComparison);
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
      id: 'S4',
      name: 'SSVC',
      hint:
        'El árbol de decisión de CISA: la explotación (activa si está en KEV), si es automatizable, el impacto ' +
        'técnico y la misión y bienestar (el valor del servicio más valioso) dan Track, Track*, Attend o Act. ' +
        'Dentro de cada acción, por EPSS. «aprox.»: NVD no trae los puntos de CISA y salen de KEV y del CVSS.',
    },
    {
      id: 'S5',
      name: 'BOD 26-04',
      hint:
        'La tabla 1 de la directiva BOD 26-04 de CISA: si está expuesta a Internet (algún servicio en la DMZ), si ' +
        'está en KEV, si es automatizable y su impacto técnico dan el plazo, de «3 días y triaje forense» a «en la ' +
        'próxima actualización». Dentro de cada plazo, por EPSS. «aprox.» como en S4.',
    },
    {
      id: 'S6',
      name: 'solo EPSS',
      hint: 'Solo la probabilidad de que la CVE se explote en 30 días, sin su gravedad: compárala con S2 para ver cuánto aporta el CVSS.',
    },
  ];
  /**
   * How many decimals the score of each strategy shows: CVSS and MARISMA risk with 1, the products and EPSS with more.
   * S4 and S5 show their action or deadline instead; the number is only in its title.
   */
  protected readonly scoreFormat: Record<StrategyId, string> = {
    S1: '1.1-1',
    S2: '1.3-3',
    S3: '1.1-1',
    S4: '1.2-5',
    S5: '1.2-5',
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

  protected readonly catalogue = toSignal(this.api.controlCatalogue().pipe(catchError(() => of([]))), {
    initialValue: [],
  });

  /** The catalogue of the top bar */
  protected readonly scenario = this.state.code;
  protected readonly params = signal<RankingParameters>({ ...DEFAULT_PARAMETERS });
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
  /** S4 shows CISA's action and S5 the BOD 26-04 deadline instead of a number. */
  protected readonly scoreHeader = computed(() =>
    ({ S4: 'Acción', S5: 'Plazo' })[this.params().strategy as 'S4' | 'S5'] ?? 'Puntuación',
  );
  protected readonly currentStrategy = computed(
    () => this.strategies.find((s) => s.id === this.params().strategy) ?? this.strategies[0],
  );
  protected readonly rows = computed(() => this.ranking()?.cves ?? []);
  protected readonly aboveTarget = computed(
    () => this.rows().filter((r) => r.level != null && r.level > this.targetLevel()).length,
  );
  protected readonly serviceNames = computed(() => new Map(this.services().map((s) => [s.code, s.name])));

  // The order as a Material table (S1-18)
  protected readonly columns = computed(() => [
    'move',
    'position',
    'cve',
    'score',
    ...(this.isS3() ? ['level'] : []),
    'cvss',
    'epss',
    'kev',
    'services',
    'published',
  ]);
  protected readonly filters = signal<Filters>({ text: '', onlyAbove: false });
  protected readonly dataSource = new MatTableDataSource<RankedRow>([]);
  private readonly sort = viewChild.required(MatSort);
  private readonly paginator = viewChild.required(MatPaginator);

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

    // Another catalogue: its own T
    effect(() => {
      this.scenario();
      untracked(() => {
        if (this.params().date) {
          this.params.update((p) => ({ ...p, date: null }));
        }
      });
    });

    this.dataSource.filterPredicate = (row, json) => this.matches(row, JSON.parse(json) as Filters);
    this.dataSource.sortingDataAccessor = (row, column) => this.sortValue(row, column);
    effect(() => {
      this.dataSource.sort = this.sort();
      this.dataSource.paginator = this.paginator();
    });
    effect(() => (this.dataSource.data = this.rows()));
    effect(() => (this.dataSource.filter = JSON.stringify({ ...this.filters(), level: this.targetLevel() })));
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

  /** Back to the backend's defaults; the strategy, the scenario and what is saved in it stay. */
  protected reset(): void {
    this.params.update((p) => ({ ...DEFAULT_PARAMETERS, strategy: p.strategy }));
    this.targetLevel.set(DEFAULT_TARGET_LEVEL);
  }

  protected patchFilters(change: Partial<Filters>): void {
    this.filters.update((f) => ({ ...f, ...change }));
  }

  protected revalue(service: ServiceView, field: 'confidentiality' | 'integrity' | 'availability' | 'exposure', value: string): void {
    const changed = { ...service, [field]: value } as ServiceView;
    this.api.revalue(this.scenario(), changed).subscribe({
      next: () => this.changed(),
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
      next: () => this.changed(),
      error: () => this.error.set(`No se pudo guardar la cobertura de ${service}`),
    });
  }

  protected controlTitle(control: ControlId): string {
    const c = this.catalogue().find((x) => x.control === control);
    if (!c) {
      return '';
    }
    // Only the names of the threats: MAGERIT v4 has no codes for them (S3-1)
    const threats = c.threats.map((t) => t.label.toLowerCase()).join(', ');
    return `${c.label}. Frena: ${threats}.${c.onlyWhen ? ' Solo cuenta si: ' + c.onlyWhen + '.' : ''}`;
  }

  protected moveOf(cve: string): Move | undefined {
    return this.moves().get(cve);
  }

  /** Something saved in the scenario: the order again here, and the comparison of the other pages too. */
  private changed(): void {
    this.comparisons.forget(this.scenario());
    this.saved.update((n) => n + 1);
  }

  private matches(row: RankedRow, f: Filters): boolean {
    if (f.onlyAbove && this.isS3() && !((row.level ?? 0) > this.targetLevel())) {
      return false;
    }
    const text = f.text.trim().toLowerCase();
    return (
      !text ||
      [row.cve, ...row.services, ...row.services.map((s) => this.serviceNames().get(s) ?? '')].some((v) =>
        v.toLowerCase().includes(text),
      )
    );
  }

  private sortValue(row: RankedRow, column: string): string | number {
    switch (column) {
      case 'move': {
        const move = this.moveOf(row.cve);
        return move === 'new' ? Number.MAX_SAFE_INTEGER : (move ?? 0);
      }
      case 'kev':
        return row.inKevSince ?? '';
      case 'services':
        return row.services.length;
      case 'score':
        return row.score ?? -1;
      default:
        return ((row as unknown as Record<string, string | number | null>)[column] ?? -1) as string | number;
    }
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
