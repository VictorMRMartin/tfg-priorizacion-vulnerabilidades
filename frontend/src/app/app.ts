import { Component } from '@angular/core';
import { RouterLink, RouterLinkActive, RouterOutlet } from '@angular/router';

/** The frame of every page: the title, the menu and the notices of the data sources (RNF-04). */
@Component({
  selector: 'app-root',
  imports: [RouterOutlet, RouterLink, RouterLinkActive],
  template: `
    <header>
      <h1>Priorización de vulnerabilidades</h1>
      <nav>
        <a routerLink="/panel" routerLinkActive="active">Panel de parámetros</a>
        <a routerLink="/fuentes" routerLinkActive="active">Datos de las fuentes (sprint 0)</a>
      </nav>
    </header>

    <router-outlet />

    <footer>
      <p>This product uses the NVD API but is not endorsed or certified by the NVD.</p>
      <p>
        EPSS: <a href="https://www.first.org/epss/" target="_blank" rel="noopener">FIRST</a>. Catálogo KEV:
        <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" target="_blank" rel="noopener">CISA</a>.
      </p>
    </footer>
  `,
})
export class App {}
