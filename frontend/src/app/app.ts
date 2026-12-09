import { Component, inject } from '@angular/core';
import { RouterLink, RouterLinkActive, RouterOutlet } from '@angular/router';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatListModule } from '@angular/material/list';
import { MatSelectModule } from '@angular/material/select';
import { MatSidenavModule } from '@angular/material/sidenav';
import { MatToolbarModule } from '@angular/material/toolbar';

import { ScenarioState } from './shared/scenario-state';

/**
 * The frame of every page (S1-18): the top bar with the catalogue every page works on, the side menu (Catálogos,
 * Activos, Vulnerabilidades and Panel) and the notices of the data sources (RNF-04).
 */
@Component({
  selector: 'app-root',
  imports: [
    RouterOutlet,
    RouterLink,
    RouterLinkActive,
    MatFormFieldModule,
    MatListModule,
    MatSelectModule,
    MatSidenavModule,
    MatToolbarModule,
  ],
  template: `
    <mat-toolbar class="topbar">
      <span class="app-title">Priorización de vulnerabilidades</span>
      <span class="spacer"></span>
      <mat-form-field appearance="outline" subscriptSizing="dynamic" class="catalogue-select">
        <mat-label>Catálogo</mat-label>
        <mat-select [value]="state.code()" (selectionChange)="state.select($event.value)">
          @for (s of state.scenarios(); track s.code) {
            <mat-option [value]="s.code">{{ s.name }} · {{ s.code }}</mat-option>
          }
        </mat-select>
      </mat-form-field>
      @if (state.current(); as c) {
        <span class="t-date" title="Día de referencia: lo publicado después no existe aún para este catálogo">
          T = {{ c.referenceDate }}</span>
      }
    </mat-toolbar>

    <mat-sidenav-container class="shell">
      <mat-sidenav mode="side" opened class="sidenav">
        <mat-nav-list>
          @for (item of menu; track item.path) {
            <a mat-list-item [routerLink]="item.path" routerLinkActive #active="routerLinkActive"
              [activated]="active.isActive">
              <span matListItemTitle>{{ item.label }}</span>
              <span matListItemLine class="menu-hint">{{ item.hint }}</span>
            </a>
          }
        </mat-nav-list>
        <footer>
          <p>This product uses the NVD API but is not endorsed or certified by the NVD.</p>
          <p>
            EPSS: <a href="https://www.first.org/epss/" target="_blank" rel="noopener">FIRST</a>.
            KEV: <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" target="_blank"
              rel="noopener">CISA</a>.
          </p>
        </footer>
      </mat-sidenav>
      <mat-sidenav-content class="content">
        <router-outlet />
      </mat-sidenav-content>
    </mat-sidenav-container>
  `,
})
export class App {
  protected readonly state = inject(ScenarioState);

  protected readonly menu = [
    { path: '/catalogos', label: 'Catálogos', hint: 'Qué organización y qué día T' },
    { path: '/activos', label: 'Activos', hint: 'Equipos, firmware, sistemas y programas' },
    { path: '/vulnerabilidades', label: 'Vulnerabilidades', hint: 'Las CVE y su puesto en cada estrategia' },
    { path: '/panel', label: 'Panel', hint: 'Parámetros y orden recalculado' },
  ];
}
