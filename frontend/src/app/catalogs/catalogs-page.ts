import { Component, effect, inject, viewChild } from '@angular/core';
import { DecimalPipe } from '@angular/common';
import { toObservable, toSignal } from '@angular/core/rxjs-interop';
import { RouterLink } from '@angular/router';
import { MatButtonModule } from '@angular/material/button';
import { MatSort, MatSortModule } from '@angular/material/sort';
import { MatTableDataSource, MatTableModule } from '@angular/material/table';
import { catchError, of, switchMap } from 'rxjs';

import { PanelApi, ServiceView } from '../panel/panel-api';
import { ScenarioSummary } from '../shared/catalog-api';
import { ScenarioState } from '../shared/scenario-state';

/** MAGERIT levels as the documents write them. */
const LEVELS: Record<string, string> = { VERY_LOW: 'MB', LOW: 'B', MEDIUM: 'M', HIGH: 'A', VERY_HIGH: 'MA' };
const ZONES: Record<string, string> = { DMZ: 'DMZ / Internet', LAN: 'LAN', ISOLATED: 'Aislado' };
const CRITICALITIES: Record<string, string> = { CRITICAL: 'Crítica', HIGH: 'Alta', MEDIUM: 'Media', LOW: 'Baja' };

/**
 * S1-18 Catálogos: the catalogues loaded, generated (pequeña, mediana, grande) or written by hand, with how much
 * each one holds; choosing one here or in the top bar changes every page. Below, the services of the chosen one.
 */
@Component({
  selector: 'app-catalogs-page',
  imports: [DecimalPipe, RouterLink, MatButtonModule, MatSortModule, MatTableModule],
  template: `
    <div class="title-row">
      <h2>Catálogos</h2>
      <a mat-flat-button routerLink="/catalogos/generar">Generar catálogo</a>
    </div>
    <p class="hint">
      Cada catálogo es una organización en un día T: sus servicios, sus componentes en capas (equipo → firmware →
      sistema → programa) y las CVE de cada uno publicadas antes de T. Pulsa una fila para trabajar con él, o genera
      otro desde un perfil (pequeña, mediana o grande) con otra semilla u otro día T.
    </p>

    <div class="mat-elevation-z1 table-card">
      <table mat-table [dataSource]="catalogues" matSort>
        <ng-container matColumnDef="code">
          <th mat-header-cell *matHeaderCellDef mat-sort-header>Código</th>
          <td mat-cell *matCellDef="let s"><b>{{ s.code }}</b></td>
        </ng-container>
        <ng-container matColumnDef="name">
          <th mat-header-cell *matHeaderCellDef mat-sort-header>Nombre</th>
          <td mat-cell *matCellDef="let s">{{ s.name }}</td>
        </ng-container>
        <ng-container matColumnDef="referenceDate">
          <th mat-header-cell *matHeaderCellDef mat-sort-header>T</th>
          <td mat-cell *matCellDef="let s">{{ s.referenceDate }}</td>
        </ng-container>
        <ng-container matColumnDef="services">
          <th mat-header-cell *matHeaderCellDef mat-sort-header class="num">Servicios</th>
          <td mat-cell *matCellDef="let s" class="num">{{ s.services }}</td>
        </ng-container>
        <ng-container matColumnDef="components">
          <th mat-header-cell *matHeaderCellDef mat-sort-header class="num">Componentes</th>
          <td mat-cell *matCellDef="let s" class="num">{{ s.components | number }}</td>
        </ng-container>
        <ng-container matColumnDef="cves">
          <th mat-header-cell *matHeaderCellDef mat-sort-header class="num">CVE</th>
          <td mat-cell *matCellDef="let s" class="num">{{ s.cves | number }}</td>
        </ng-container>
        <ng-container matColumnDef="findings">
          <th mat-header-cell *matHeaderCellDef mat-sort-header class="num"
            title="Pares componente-CVE: una CVE de Windows en 300 puestos cuenta 300 veces">Hallazgos</th>
          <td mat-cell *matCellDef="let s" class="num">{{ s.findings | number }}</td>
        </ng-container>
        <tr mat-header-row *matHeaderRowDef="columns"></tr>
        <tr mat-row *matRowDef="let s; columns: columns" class="clickable" [class.selected]="s.code === state.code()"
          (click)="state.select(s.code)"></tr>
        <tr class="mat-mdc-row" *matNoDataRow>
          <td class="mat-mdc-cell" colspan="7">Sin catálogos. ¿Está arrancado el backend?</td>
        </tr>
      </table>
    </div>

    @if (state.current(); as c) {
      <h2>Servicios de «{{ c.name }}»</h2>
      <p class="hint">
        El valor (C, I y D de MAGERIT) y la zona de cada servicio. Se cambian en el
        <a routerLink="/panel">panel</a>.
      </p>
      <div class="mat-elevation-z1 table-card">
        <table mat-table [dataSource]="services()">
          <ng-container matColumnDef="code">
            <th mat-header-cell *matHeaderCellDef>Servicio</th>
            <td mat-cell *matCellDef="let s"><b>{{ s.code }}</b> {{ s.name }}</td>
          </ng-container>
          <ng-container matColumnDef="value">
            <th mat-header-cell *matHeaderCellDef>C · I · D</th>
            <td mat-cell *matCellDef="let s">
              {{ levels[s.confidentiality] }} · {{ levels[s.integrity] }} · {{ levels[s.availability] }}
            </td>
          </ng-container>
          <ng-container matColumnDef="criticality">
            <th mat-header-cell *matHeaderCellDef>Criticidad</th>
            <td mat-cell *matCellDef="let s">{{ criticalities[s.criticality] ?? s.criticality }}</td>
          </ng-container>
          <ng-container matColumnDef="exposure">
            <th mat-header-cell *matHeaderCellDef>Zona</th>
            <td mat-cell *matCellDef="let s">{{ zones[s.exposure] }}</td>
          </ng-container>
          <ng-container matColumnDef="components">
            <th mat-header-cell *matHeaderCellDef class="num" title="Los que usa directamente">Componentes</th>
            <td mat-cell *matCellDef="let s" class="num">{{ s.components.length }}</td>
          </ng-container>
          <ng-container matColumnDef="layers">
            <th mat-header-cell *matHeaderCellDef class="num"
              title="Esos componentes y todo lo que hay debajo de ellos, hasta el equipo">Capas</th>
            <td mat-cell *matCellDef="let s" class="num">{{ s.layers.length }}</td>
          </ng-container>
          <tr mat-header-row *matHeaderRowDef="serviceColumns"></tr>
          <tr mat-row *matRowDef="let s; columns: serviceColumns"></tr>
        </table>
      </div>
      <p>
        <a mat-flat-button routerLink="/activos">Ver sus activos</a>
        <a mat-button routerLink="/vulnerabilidades">Ver sus vulnerabilidades</a>
      </p>
    }
  `,
  styles: `
    .title-row { display: flex; align-items: center; gap: 24px; }
  `,
})
export class CatalogsPage {
  protected readonly state = inject(ScenarioState);
  private readonly api = inject(PanelApi);

  protected readonly columns = ['code', 'name', 'referenceDate', 'services', 'components', 'cves', 'findings'];
  protected readonly serviceColumns = ['code', 'value', 'criticality', 'exposure', 'components', 'layers'];
  protected readonly levels = LEVELS;
  protected readonly zones = ZONES;
  protected readonly criticalities = CRITICALITIES;

  protected readonly catalogues = new MatTableDataSource<ScenarioSummary>([]);
  private readonly sort = viewChild.required(MatSort);

  protected readonly services = toSignal(
    toObservable(this.state.code).pipe(
      switchMap((code) => this.api.services(code).pipe(catchError(() => of([] as ServiceView[])))),
    ),
    { initialValue: [] as ServiceView[] },
  );

  constructor() {
    effect(() => (this.catalogues.data = this.state.scenarios()));
    effect(() => (this.catalogues.sort = this.sort()));
  }
}
