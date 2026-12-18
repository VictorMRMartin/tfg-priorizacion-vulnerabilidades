import { Component, inject, signal } from '@angular/core';
import { RouterLink, RouterLinkActive, RouterOutlet } from '@angular/router';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatListModule } from '@angular/material/list';
import { MatSelectModule } from '@angular/material/select';
import { MatSidenavModule } from '@angular/material/sidenav';
import { MatToolbarModule } from '@angular/material/toolbar';

import { ScenarioState } from './shared/scenario-state';

/**
 * The frame of every page (S1-18): the top bar with the catalogue every page works on, the side menu (Catálogos,
 * Cuadro de mandos since S2-2, Activos, Vulnerabilidades and Panel) and the notices of the data sources (RNF-04). The menu stays hidden, so the
 * pages get the whole width, and opens over the page from the left edge.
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

    <!-- The menu is hidden and opens over the page when the cursor reaches the left edge (or on a click there) -->
    <mat-sidenav-container class="shell" [hasBackdrop]="false">
      <mat-sidenav mode="over" class="sidenav" [autoFocus]="false" [opened]="menuOpen()" (mouseleave)="menuOpen.set(false)"
        (closedStart)="menuOpen.set(false)">
        <mat-nav-list>
          @for (item of menu; track item.path) {
            <a mat-list-item [routerLink]="item.path" routerLinkActive #active="routerLinkActive"
              [activated]="active.isActive" (click)="menuOpen.set(false)">
              <span matListItemTitle>{{ item.label }}</span>
              <span matListItemLine class="menu-hint">{{ item.hint }}</span>
            </a>
          }
        </mat-nav-list>
      </mat-sidenav>
      <mat-sidenav-content class="content">
        <button type="button" class="menu-edge" aria-label="Abrir el menú" title="Menú"
          (mouseenter)="menuOpen.set(true)" (click)="menuOpen.set(true)">›</button>
        <router-outlet />
        <!-- RNF-04: the notices of the data sources, on every page -->
        <footer class="notices">
          This product uses the NVD API but is not endorsed or certified by the NVD.
          EPSS: <a href="https://www.first.org/epss/" target="_blank" rel="noopener">FIRST</a>.
          KEV: <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" target="_blank"
            rel="noopener">CISA</a>.
        </footer>
      </mat-sidenav-content>
    </mat-sidenav-container>
  `,
})
export class App {
  protected readonly state = inject(ScenarioState);
  protected readonly menuOpen = signal(false);

  protected readonly menu = [
    { path: '/catalogos', label: 'Catálogos', hint: 'Qué organización y qué día T' },
    { path: '/cuadro-de-mandos', label: 'Cuadro de mandos', hint: 'Las 10 CVE más urgentes de cada estrategia' },
    { path: '/activos', label: 'Activos', hint: 'Equipos, firmware, sistemas y programas' },
    { path: '/vulnerabilidades', label: 'Vulnerabilidades', hint: 'Las CVE y su puesto en cada estrategia' },
    { path: '/panel', label: 'Panel', hint: 'Parámetros y orden recalculado' },
  ];
}
