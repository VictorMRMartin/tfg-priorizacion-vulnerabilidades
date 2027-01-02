import { Component, computed, effect, inject, signal, viewChild } from '@angular/core';
import { DecimalPipe } from '@angular/common';
import { takeUntilDestroyed, toObservable, toSignal } from '@angular/core/rxjs-interop';
import { ActivatedRoute, Router, RouterLink } from '@angular/router';
import { MatButtonModule } from '@angular/material/button';
import { MatButtonToggleModule } from '@angular/material/button-toggle';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatInputModule } from '@angular/material/input';
import { MatPaginator, MatPaginatorModule } from '@angular/material/paginator';
import { MatProgressBarModule } from '@angular/material/progress-bar';
import { MatSelectModule } from '@angular/material/select';
import { MatSlideToggleModule } from '@angular/material/slide-toggle';
import { MatSort, MatSortModule } from '@angular/material/sort';
import { MatTableDataSource, MatTableModule } from '@angular/material/table';
import { catchError, combineLatest, map, of, switchMap, tap } from 'rxjs';

import { StrategyId } from '../panel/panel-api';
import { CvssBadge, KevBadge, severity } from '../shared/badges';
import { CatalogApi, CveRow } from '../shared/catalog-api';
import { ResolutionBar, ResolutionState, ResolveButton } from '../shared/resolutions';
import { ScenarioState } from '../shared/scenario-state';
import { COMPARED, Comparison, StrategyComparison, spread } from '../shared/strategy-comparison';

interface Filters {
  text: string;
  severity: string;
  onlyKev: boolean;
}

type Status = 'Pendientes' | 'Resueltas' | 'Todas';

const NAMES: Record<StrategyId, string> = {
  S1: 'gravedad, CVSS',
  S2: 'CVSS × EPSS',
  S3: 'riesgo MARISMA',
  S4: 'SSVC',
  S5: 'BOD 26-04',
  S6: 'solo EPSS',
};

/**
 * S1-18 Vulnerabilidades: the CVEs of the catalogue published before T with their CVSS, EPSS and KEV on day T, and
 * the place each strategy gives them with its parameters by default, to compare S1 to S6 side by side.
 * Redoes the findings table of sprint 0. ?componente=C0001 shows only the CVEs of that component. Each CVE can be
 * marked as resolved (S3-2): it leaves the pending ones and the places are worked out again.
 */
@Component({
  selector: 'app-vulnerabilities-page',
  imports: [
    DecimalPipe,
    RouterLink,
    MatButtonModule,
    MatButtonToggleModule,
    MatFormFieldModule,
    MatInputModule,
    MatPaginatorModule,
    MatProgressBarModule,
    MatSelectModule,
    MatSlideToggleModule,
    MatSortModule,
    MatTableModule,
    CvssBadge,
    KevBadge,
    ResolutionBar,
    ResolveButton,
  ],
  template: `
    <h2>Vulnerabilidades de «{{ state.current()?.name ?? state.code() }}»</h2>
    <p class="hint">
      Cada CVE una vez, con lo que se sabía de ella el día T ({{ state.current()?.referenceDate }}). Las columnas S1 a
      S6 son el puesto que le da cada estrategia con sus parámetros por defecto; «Diferencia» es lo lejos que la
      ponen la que más y la que menos. Pulsa una CVE para ver de dónde sale.
    </p>

    <app-resolution-bar />

    @if (component(); as c) {
      <p class="filter-note">
        Solo las CVE del componente <b>{{ c }}</b>.
        <a mat-button [routerLink]="[]" [queryParams]="{}">Ver todas</a>
      </p>
    }

    <div class="table-tools">
      <mat-button-toggle-group [value]="status()" (change)="status.set($event.value)" hideSingleSelectionIndicator
        aria-label="Estado">
        @for (s of statuses; track s) {
          <mat-button-toggle [value]="s">{{ s }}</mat-button-toggle>
        }
      </mat-button-toggle-group>
      <mat-form-field appearance="outline" subscriptSizing="dynamic" class="grow">
        <mat-label>Filtrar</mat-label>
        <input matInput (input)="patch({ text: $any($event.target).value })" placeholder="CVE, servicio o fuente del CVSS" />
      </mat-form-field>
      <mat-form-field appearance="outline" subscriptSizing="dynamic">
        <mat-label>Gravedad</mat-label>
        <mat-select [value]="filters().severity" (selectionChange)="patch({ severity: $event.value })">
          @for (s of severities; track s) {
            <mat-option [value]="s">{{ s }}</mat-option>
          }
        </mat-select>
      </mat-form-field>
      <mat-slide-toggle [checked]="filters().onlyKev" (change)="patch({ onlyKev: $event.checked })">
        Solo en KEV el día T
      </mat-slide-toggle>
      <span class="muted">{{ dataSource.filteredData.length }} de {{ rows().length }} CVE</span>
    </div>

    <div class="mat-elevation-z1 table-card">
      <mat-progress-bar mode="indeterminate" [style.visibility]="loading() || comparing() ? 'visible' : 'hidden'" />
      <table mat-table [dataSource]="dataSource" matSort matSortActive="S3" matSortDirection="asc">
        <ng-container matColumnDef="resolved">
          <th mat-header-cell *matHeaderCellDef><span class="cdk-visually-hidden">Resuelta</span></th>
          <td mat-cell *matCellDef="let r"><app-resolve [cve]="r.cve" /></td>
        </ng-container>
        <ng-container matColumnDef="cve">
          <th mat-header-cell *matHeaderCellDef mat-sort-header>CVE</th>
          <td mat-cell *matCellDef="let r" class="nowrap"><a [routerLink]="['/vulnerabilidades', r.cve]">{{ r.cve }}</a></td>
        </ng-container>
        <ng-container matColumnDef="cvss">
          <th mat-header-cell *matHeaderCellDef mat-sort-header>CVSS</th>
          <td mat-cell *matCellDef="let r">
            <app-cvss [score]="r.cvss" [version]="r.cvssVersion" />
            @if (r.cvssSource) {
              <div class="muted small">{{ r.cvssVersion }} · {{ r.cvssSource }}</div>
            }
          </td>
        </ng-container>
        <ng-container matColumnDef="epss">
          <th mat-header-cell *matHeaderCellDef mat-sort-header class="num">EPSS</th>
          <td mat-cell *matCellDef="let r" class="num nowrap" [title]="r.epssDate ? 'EPSS del ' + r.epssDate : 'Sin EPSS hasta T'">
            @if (r.epss != null) {
              {{ r.epss * 100 | number: '1.2-2' }} %
              <div class="muted small">percentil {{ r.percentile * 100 | number: '1.0-0' }}</div>
            } @else {
              <span class="muted">—</span>
            }
          </td>
        </ng-container>
        <ng-container matColumnDef="kev">
          <th mat-header-cell *matHeaderCellDef mat-sort-header>KEV</th>
          <td mat-cell *matCellDef="let r"><app-kev [since]="r.inKevSince" [atT]="r.kevAtT" /></td>
        </ng-container>
        <ng-container matColumnDef="published">
          <th mat-header-cell *matHeaderCellDef mat-sort-header>Publicada</th>
          <td mat-cell *matCellDef="let r" class="nowrap">{{ r.published }}</td>
        </ng-container>
        <ng-container matColumnDef="components">
          <th mat-header-cell *matHeaderCellDef mat-sort-header class="num" title="En cuántos componentes está">Comp.</th>
          <td mat-cell *matCellDef="let r" class="num">{{ r.components }}</td>
        </ng-container>
        <ng-container matColumnDef="services">
          <th mat-header-cell *matHeaderCellDef>Servicios</th>
          <td mat-cell *matCellDef="let r" class="nowrap">
            @for (s of r.services; track s) {
              <span class="tag">{{ s }}</span>
            }
          </td>
        </ng-container>
        @for (s of compared; track s) {
          <ng-container [matColumnDef]="s">
            <th mat-header-cell *matHeaderCellDef mat-sort-header class="num strategy" [title]="s + ' (' + names[s] + ')'">
              {{ s }}</th>
            <td mat-cell *matCellDef="let r" class="num strategy">
              @let placing = comparison()?.byCve?.get(r.cve)?.[s];
              @if (placing) {
                <span [class.top]="placing.position <= 10" [class.nodata]="placing.noData"
                  [title]="placing.noData ? 'Sin datos para ' + s
                    : placing.label ? placing.label + (placing.approximated ? ' (aprox.)' : '')
                    : 'Puntuación ' + (placing.score | number: '1.0-3')">
                  {{ placing.position }}</span>
              }
            </td>
          </ng-container>
        }
        <ng-container matColumnDef="spread">
          <th mat-header-cell *matHeaderCellDef mat-sort-header class="num"
            title="El puesto más bajo menos el más alto entre las seis estrategias">Diferencia</th>
          <td mat-cell *matCellDef="let r" class="num">{{ spreadOf(r.cve) }}</td>
        </ng-container>
        <tr mat-header-row *matHeaderRowDef="columns; sticky: true"></tr>
        <tr mat-row *matRowDef="let r; columns: columns" class="clickable" (click)="open(r.cve)"></tr>
        <tr class="mat-mdc-row" *matNoDataRow>
          <td class="mat-mdc-cell" [attr.colspan]="columns.length">
            {{ loading() ? 'Cargando…' : 'Ninguna CVE con ese filtro.' }}
          </td>
        </tr>
      </table>
      <mat-paginator [pageSizeOptions]="[25, 50, 100, 500]" [pageSize]="50" showFirstLastButtons />
    </div>
  `,
})
export class VulnerabilitiesPage {
  protected readonly state = inject(ScenarioState);
  private readonly api = inject(CatalogApi);
  private readonly comparisons = inject(StrategyComparison);
  private readonly resolutions = inject(ResolutionState);
  private readonly router = inject(Router);
  private readonly route = inject(ActivatedRoute);

  protected readonly compared = COMPARED;
  protected readonly names = NAMES;
  protected readonly severities = ['Todas', 'Crítica', 'Alta', 'Media', 'Baja', 'sin CVSS'];
  protected readonly statuses: Status[] = ['Pendientes', 'Resueltas', 'Todas'];
  protected readonly columns = [
    'resolved', 'cve', 'cvss', 'epss', 'kev', 'published', 'components', 'services', ...COMPARED, 'spread',
  ];

  /** ?componente=: only the CVEs of that component */
  protected readonly component = toSignal(this.route.queryParamMap.pipe(map((q) => q.get('componente'))), {
    initialValue: null,
  });

  protected readonly loading = signal(false);
  protected readonly rows = signal<CveRow[]>([]);
  protected readonly comparison = signal<Comparison | null>(null);
  protected readonly comparing = signal(false);
  protected readonly status = signal<Status>('Pendientes');
  protected readonly filters = signal<Filters>({ text: '', severity: 'Todas', onlyKev: false });

  protected readonly dataSource = new MatTableDataSource<CveRow>([]);
  private readonly sort = viewChild.required(MatSort);
  private readonly paginator = viewChild.required(MatPaginator);

  private readonly byCve = computed(() => this.comparison()?.byCve);

  constructor() {
    this.dataSource.filterPredicate = (row, json) => matches(row, JSON.parse(json) as Filters);
    this.dataSource.sortingDataAccessor = (row, column) => this.sortValue(row, column);

    combineLatest([toObservable(this.state.code), toObservable(this.component)])
      .pipe(
        tap(() => this.loading.set(true)),
        switchMap(([code, component]) => this.api.cves(code, component).pipe(catchError(() => of([] as CveRow[])))),
        takeUntilDestroyed(),
      )
      .subscribe((rows) => {
        this.loading.set(false);
        this.rows.set(rows);
      });
    // Again when a CVE is resolved or opened again; the places before stay until the new ones arrive
    let compared: string | null = null;
    toObservable(computed(() => ({ code: this.state.code(), change: this.resolutions.version() })))
      .pipe(
        tap(({ code }) => {
          this.comparing.set(true);
          if (code !== compared) {
            this.comparison.set(null);
          }
          compared = code;
        }),
        switchMap(({ code }) => this.comparisons.of(code).pipe(catchError(() => of(null)))),
        takeUntilDestroyed(),
      )
      .subscribe((comparison) => {
        this.comparing.set(false);
        this.comparison.set(comparison);
      });

    effect(() => {
      this.dataSource.sort = this.sort();
      this.dataSource.paginator = this.paginator();
    });
    // Again when the places arrive, so the order by S3 is applied
    effect(() => {
      this.byCve();
      const status = this.status();
      const resolved = this.resolutions.resolved();
      this.dataSource.data =
        status === 'Todas' ? this.rows() : this.rows().filter((r) => resolved.has(r.cve) === (status === 'Resueltas'));
    });
    effect(() => (this.dataSource.filter = JSON.stringify(this.filters())));
  }

  protected patch(change: Partial<Filters>): void {
    this.filters.update((f) => ({ ...f, ...change }));
  }

  protected spreadOf(cve: string): number | string {
    return spread(this.byCve()?.get(cve)) ?? '';
  }

  protected open(cve: string): void {
    this.router.navigate(['/vulnerabilidades', cve]);
  }

  private sortValue(row: CveRow, column: string): string | number {
    const placings = this.byCve()?.get(row.cve);
    switch (column) {
      case 'S1':
      case 'S2':
      case 'S3':
      case 'S4':
      case 'S5':
      case 'S6':
        return placings?.[column]?.position ?? Number.MAX_SAFE_INTEGER;
      case 'spread':
        return spread(placings) ?? -1;
      case 'cvss':
        return row.cvss ?? -1;
      case 'epss':
        return row.epss ?? -1;
      case 'kev':
        return row.inKevSince ?? '';
      default:
        return (row as unknown as Record<string, string | number>)[column];
    }
  }
}

function matches(row: CveRow, f: Filters): boolean {
  if (f.onlyKev && !row.kevAtT) {
    return false;
  }
  if (f.severity !== 'Todas') {
    const label = severity(row.cvss)?.label ?? 'sin CVSS';
    if (label !== f.severity) {
      return false;
    }
  }
  const text = f.text.trim().toLowerCase();
  return !text || [row.cve, row.cvssSource ?? '', ...row.services].some((v) => v.toLowerCase().includes(text));
}
