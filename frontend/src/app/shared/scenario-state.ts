import { Injectable, computed, inject, signal } from '@angular/core';
import { catchError, of } from 'rxjs';

import { CatalogApi, ScenarioSummary } from './catalog-api';

const STORAGE_KEY = 'catalogo';

/**
 * The catalogue every page works on, chosen in the top bar (S1-18). It is remembered in the browser, so a reload
 * keeps it.
 */
@Injectable({ providedIn: 'root' })
export class ScenarioState {
  private readonly api = inject(CatalogApi);

  /** The catalogues loaded in the database; read again after loading one from the web (S2-1). */
  readonly scenarios = signal<ScenarioSummary[]>([]);

  readonly code = signal(localStorage.getItem(STORAGE_KEY) ?? 'pequena');

  readonly current = computed(() => this.scenarios().find((s) => s.code === this.code()) ?? null);

  constructor() {
    this.reload();
  }

  /** Reads the list of catalogues again. */
  reload(): void {
    this.api
      .scenarios()
      .pipe(catchError(() => of([] as ScenarioSummary[])))
      .subscribe((list) => this.scenarios.set(list));
  }

  select(code: string): void {
    this.code.set(code);
    localStorage.setItem(STORAGE_KEY, code);
  }
}
