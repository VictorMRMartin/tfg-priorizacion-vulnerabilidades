import { Component, computed, effect, inject, signal, viewChild } from '@angular/core';
import { takeUntilDestroyed, toObservable } from '@angular/core/rxjs-interop';
import { RouterLink } from '@angular/router';
import { MatButtonToggleModule } from '@angular/material/button-toggle';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatInputModule } from '@angular/material/input';
import { MatPaginator, MatPaginatorModule } from '@angular/material/paginator';
import { MatProgressBarModule } from '@angular/material/progress-bar';
import { MatSlideToggleModule } from '@angular/material/slide-toggle';
import { MatSort, MatSortModule } from '@angular/material/sort';
import { MatTableDataSource, MatTableModule } from '@angular/material/table';
import { catchError, of, switchMap, tap } from 'rxjs';

import { CvssBadge, layerLabel } from '../shared/badges';
import { CatalogApi, InventoryRow } from '../shared/catalog-api';
import { ScenarioState } from '../shared/scenario-state';

/** A component with what the table shows besides the API's data. */
interface AssetRow extends InventoryRow {
  kind: string;
  deviceName: string;
}

interface Filters {
  text: string;
  kind: string;
  onlyWithCves: boolean;
}

/**
 * S1-18 Activos: every component of the catalogue (devices, firmware, systems and programs) with the device under
 * it, the services above it and its pending CVEs before T. Redoes the asset table of sprint 0 with the layers of S1-6.
 */
@Component({
  selector: 'app-assets-page',
  imports: [
    RouterLink,
    MatButtonToggleModule,
    MatFormFieldModule,
    MatInputModule,
    MatPaginatorModule,
    MatProgressBarModule,
    MatSlideToggleModule,
    MatSortModule,
    MatTableModule,
    CvssBadge,
  ],
  template: `
    <h2>Activos de «{{ state.current()?.name ?? state.code() }}»</h2>
    <p class="hint">
      Cada fila es un componente con su CPE. Una CVE de una capa llega a todos los servicios que corren encima: la del
      firmware de un servidor alcanza a todos sus programas. Pulsa un equipo para ver solo sus capas.
    </p>

    <div class="table-tools">
      <mat-form-field appearance="outline" subscriptSizing="dynamic" class="grow">
        <mat-label>Filtrar</mat-label>
        <input matInput [value]="filters().text" (input)="setText($any($event.target).value)"
          placeholder="Código, nombre, CPE, equipo o servicio" />
      </mat-form-field>
      <mat-button-toggle-group [value]="filters().kind" (change)="patch({ kind: $event.value })" hideSingleSelectionIndicator>
        @for (k of kinds; track k) {
          <mat-button-toggle [value]="k">{{ k }} {{ counts()[k] ?? '' }}</mat-button-toggle>
        }
      </mat-button-toggle-group>
      <mat-slide-toggle [checked]="filters().onlyWithCves" (change)="patch({ onlyWithCves: $event.checked })">
        Solo con CVE
      </mat-slide-toggle>
    </div>

    <div class="mat-elevation-z1 table-card">
      @if (loading()) {
        <mat-progress-bar mode="indeterminate" />
      }
      <table mat-table [dataSource]="dataSource" matSort matSortActive="code" matSortDirection="asc">
        <ng-container matColumnDef="code">
          <th mat-header-cell *matHeaderCellDef mat-sort-header>Código</th>
          <td mat-cell *matCellDef="let a"><b>{{ a.code }}</b></td>
        </ng-container>
        <ng-container matColumnDef="kind">
          <th mat-header-cell *matHeaderCellDef mat-sort-header>Capa</th>
          <td mat-cell *matCellDef="let a"><span class="layer layer-{{ a.kind }}">{{ a.kind }}</span></td>
        </ng-container>
        <ng-container matColumnDef="name">
          <th mat-header-cell *matHeaderCellDef mat-sort-header>Nombre</th>
          <td mat-cell *matCellDef="let a" class="name-cell">
            {{ a.name }}
            @if (a.webApplication) {
              <span class="tag" title="Aplicación web: el WAF cuenta en ella">web</span>
            }
            <div class="cpe one-line" [title]="a.cpe">{{ a.cpe }}</div>
          </td>
        </ng-container>
        <ng-container matColumnDef="version">
          <th mat-header-cell *matHeaderCellDef>Versión</th>
          <td mat-cell *matCellDef="let a" [title]="'De ' + (a.versionSource ?? '?')">{{ a.version }}</td>
        </ng-container>
        <ng-container matColumnDef="device">
          <th mat-header-cell *matHeaderCellDef mat-sort-header>Equipo</th>
          <td mat-cell *matCellDef="let a">
            <button type="button" class="link" (click)="setText(a.device); $event.stopPropagation()"
              [title]="a.deviceName + ': ver solo sus capas'">{{ a.device }}</button>
          </td>
        </ng-container>
        <ng-container matColumnDef="runsOn">
          <th mat-header-cell *matHeaderCellDef>Corre sobre</th>
          <td mat-cell *matCellDef="let a">{{ a.runsOn ?? '—' }}</td>
        </ng-container>
        <ng-container matColumnDef="services">
          <th mat-header-cell *matHeaderCellDef>Servicios</th>
          <td mat-cell *matCellDef="let a" class="nowrap">
            @for (s of a.services; track s) {
              <span class="tag">{{ s }}</span>
            }
          </td>
        </ng-container>
        <ng-container matColumnDef="cves">
          <th mat-header-cell *matHeaderCellDef mat-sort-header class="num" title="CVE pendientes de resolver">CVE</th>
          <td mat-cell *matCellDef="let a" class="num">
            @if (a.cves > 0) {
              <a [routerLink]="['/vulnerabilidades']" [queryParams]="{ componente: a.code }"
                title="Ver las CVE de este componente">{{ a.cves }}</a>
            } @else {
              0
            }
          </td>
        </ng-container>
        <ng-container matColumnDef="maxCvss">
          <th mat-header-cell *matHeaderCellDef mat-sort-header>CVSS máx.</th>
          <td mat-cell *matCellDef="let a">
            @if (a.cves > 0) {
              <app-cvss [score]="a.maxCvss" />
            }
          </td>
        </ng-container>
        <ng-container matColumnDef="kevAtT">
          <th mat-header-cell *matHeaderCellDef mat-sort-header class="num" title="CVE que ya estaban en KEV el día T">
            En KEV</th>
          <td mat-cell *matCellDef="let a" class="num">
            @if (a.kevAtT > 0) {
              <span class="badge kev-at">{{ a.kevAtT }} KEV</span>
            }
          </td>
        </ng-container>
        <tr mat-header-row *matHeaderRowDef="columns; sticky: true"></tr>
        <tr mat-row *matRowDef="let a; columns: columns"></tr>
        <tr class="mat-mdc-row" *matNoDataRow>
          <td class="mat-mdc-cell" [attr.colspan]="columns.length">
            {{ loading() ? 'Cargando…' : 'Ningún componente con ese filtro.' }}
          </td>
        </tr>
      </table>
      <mat-paginator [pageSizeOptions]="[25, 50, 100, 500]" [pageSize]="50" showFirstLastButtons />
    </div>
  `,
})
export class AssetsPage {
  protected readonly state = inject(ScenarioState);
  private readonly api = inject(CatalogApi);

  protected readonly columns = ['code', 'kind', 'name', 'version', 'device', 'runsOn', 'services', 'cves', 'maxCvss', 'kevAtT'];
  protected readonly kinds = ['Todas', 'Equipo', 'Firmware', 'Sistema', 'Programa'];

  protected readonly loading = signal(false);
  protected readonly rows = signal<AssetRow[]>([]);
  protected readonly filters = signal<Filters>({ text: '', kind: 'Todas', onlyWithCves: false });
  protected readonly counts = computed(() => {
    const counts: Record<string, number> = { Todas: this.rows().length };
    for (const row of this.rows()) {
      counts[row.kind] = (counts[row.kind] ?? 0) + 1;
    }
    return counts;
  });

  protected readonly dataSource = new MatTableDataSource<AssetRow>([]);
  private readonly sort = viewChild.required(MatSort);
  private readonly paginator = viewChild.required(MatPaginator);

  constructor() {
    this.dataSource.filterPredicate = (row, json) => matches(row, JSON.parse(json) as Filters);
    toObservable(this.state.code)
      .pipe(
        tap(() => this.loading.set(true)),
        switchMap((code) => this.api.inventory(code).pipe(catchError(() => of([] as InventoryRow[])))),
        takeUntilDestroyed(),
      )
      .subscribe((inventory) => {
        this.loading.set(false);
        this.rows.set(withLayers(inventory));
      });
    effect(() => {
      this.dataSource.sort = this.sort();
      this.dataSource.paginator = this.paginator();
    });
    effect(() => (this.dataSource.data = this.rows()));
    effect(() => (this.dataSource.filter = JSON.stringify(this.filters())));
  }

  protected setText(text: string): void {
    this.patch({ text });
  }

  protected patch(change: Partial<Filters>): void {
    this.filters.update((f) => ({ ...f, ...change }));
  }
}

/** Each component with what it is (by the layer under it) and the name of its device. */
function withLayers(inventory: InventoryRow[]): AssetRow[] {
  const byCode = new Map(inventory.map((c) => [c.code, c]));
  return inventory.map((c) => ({
    ...c,
    kind: layerLabel(c.type, c.cpe, c.runsOn ? byCode.get(c.runsOn)?.type : null),
    deviceName: byCode.get(c.device)?.name ?? '',
  }));
}

function matches(row: AssetRow, f: Filters): boolean {
  if (f.kind !== 'Todas' && row.kind !== f.kind) {
    return false;
  }
  if (f.onlyWithCves && row.cves === 0) {
    return false;
  }
  const text = f.text.trim().toLowerCase();
  if (!text) {
    return true;
  }
  if (/^c\d+$/.test(text)) {
    // A code: the component itself, or everything on that device
    return row.code.toLowerCase() === text || row.device.toLowerCase() === text;
  }
  return [row.code, row.name, row.cpe, row.device, row.deviceName, ...row.services].some((v) =>
    v?.toLowerCase().includes(text),
  );
}
