import { Component, Injectable, computed, inject, input, signal } from '@angular/core';
import { DecimalPipe } from '@angular/common';
import { HttpClient } from '@angular/common/http';
import { toObservable } from '@angular/core/rxjs-interop';
import { MatSnackBar } from '@angular/material/snack-bar';
import { catchError, of, switchMap, tap } from 'rxjs';

import { ScenarioState } from './scenario-state';
import { StrategyComparison } from './strategy-comparison';

/** GET /api/scenarios/{s}/resolutions (backend web/ResolutionsView) */
export interface ResolutionsView {
  scenario: string;
  /** CVEs of the catalogue published before T, resolved and pending */
  total: number;
  /** The ids of those resolved now */
  resolved: string[];
  /** The history, the latest change first */
  changes: ResolutionChange[];
}

export interface ResolutionChange {
  cve: string;
  /** true = marked as resolved; false = opened again */
  resolved: boolean;
  at: string;
  /** How many were resolved after this change */
  resolvedAfter: number;
}

/**
 * The resolved CVEs of the catalogue of the top bar (S3-2, RF-38), the same for every page. A page that shows an order
 * asks for it again when `version` changes.
 */
@Injectable({ providedIn: 'root' })
export class ResolutionState {
  private readonly http = inject(HttpClient);
  private readonly state = inject(ScenarioState);
  private readonly comparisons = inject(StrategyComparison);
  private readonly snackBar = inject(MatSnackBar);

  /** null while it loads */
  readonly view = signal<ResolutionsView | null>(null);
  readonly resolved = computed(() => new Set(this.view()?.resolved));
  /** Goes up with each change */
  readonly version = signal(0);
  readonly saving = signal(false);

  constructor() {
    // Again when the list of catalogues is read again: the current one may have been loaded again
    toObservable(computed(() => ({ code: this.state.code(), list: this.state.scenarios() })))
      .pipe(
        tap(({ code }) => {
          if (this.view()?.scenario !== code) {
            this.view.set(null);
          }
        }),
        switchMap(({ code }) =>
          this.http.get<ResolutionsView>(`/api/scenarios/${code}/resolutions`).pipe(catchError(() => of(null))),
        ),
      )
      .subscribe((view) => this.view.set(view));
  }

  /** Marks a CVE as resolved in the whole catalogue or opens it again, and offers to undo it. */
  change(cve: string, resolved: boolean, scenario = this.state.code()): void {
    if (this.saving()) {
      return;
    }
    this.saving.set(true);
    this.http.put<ResolutionsView>(`/api/scenarios/${scenario}/cves/${cve}/resolution`, { resolved }).subscribe({
      next: (view) => {
        this.saving.set(false);
        this.comparisons.forget(scenario);
        if (this.state.code() === scenario) {
          this.view.set(view);
          this.version.update((v) => v + 1);
        }
        this.snackBar
          .open(`${cve} ${resolved ? 'resuelta' : 'reabierta'}`, 'Deshacer', { duration: 6000 })
          .onAction()
          .subscribe(() => this.change(cve, !resolved, scenario));
      },
      error: (e) => {
        this.saving.set(false);
        this.snackBar.open(`No se pudo guardar ${cve} (${e.status || 'sin conexión'})`, 'Cerrar', { duration: 6000 });
      },
    });
  }
}

/** The round check of a CVE: empty while pending, green when resolved; a click changes it (S3-2). */
@Component({
  selector: 'app-resolve',
  template: `
    <button type="button" [class.done]="done()" [disabled]="!resolutions.view() || resolutions.saving()"
      [title]="done() ? 'Resuelta: pulsa para reabrirla' : 'Marcar como resuelta'"
      [attr.aria-label]="(done() ? 'Reabrir ' : 'Marcar como resuelta ') + cve()" [attr.aria-pressed]="done()"
      (click)="$event.stopPropagation(); resolutions.change(cve(), !done())">
      <span class="circle">
        <svg viewBox="0 0 16 16" aria-hidden="true"><path d="M3.5 8.5l3 3 6-6.5" /></svg>
      </span>
    </button>
  `,
  styles: `
    button { display: grid; place-items: center; width: 32px; height: 32px; padding: 0; border: none; border-radius: 50%;
      background: none; cursor: pointer; }
    button:disabled { cursor: default; }
    .circle { display: grid; place-items: center; box-sizing: border-box; width: 20px; height: 20px;
      border: 2px solid #8b97a5; border-radius: 50%; background: #fff; }
    svg { width: 14px; height: 14px; fill: none; stroke: transparent; stroke-width: 2.4; stroke-linecap: round;
      stroke-linejoin: round; }
    button:enabled:hover .circle, button:focus-visible .circle { border-color: var(--resolved); }
    button:enabled:hover svg, button:focus-visible svg { stroke: var(--resolved); }
    .done .circle { border-color: var(--resolved); background: var(--resolved); }
    .done svg, .done:enabled:hover svg, .done:focus-visible svg { stroke: #fff; }
  `,
})
export class ResolveButton {
  protected readonly resolutions = inject(ResolutionState);
  readonly cve = input.required<string>();
  protected readonly done = computed(() => this.resolutions.resolved().has(this.cve()));
}

/** How many CVEs of the catalogue are resolved, out of the total (S3-2). */
@Component({
  selector: 'app-resolution-bar',
  imports: [DecimalPipe],
  template: `
    <div class="text">
      <span><b>{{ done() }}</b> de {{ total() }} CVE resueltas</span>
      <span class="muted">{{ percent() | number: '1.0-1' }} %</span>
    </div>
    <div class="track" role="progressbar" aria-label="CVE resueltas" [attr.aria-valuenow]="done()" aria-valuemin="0"
      [attr.aria-valuemax]="total()">
      <div class="fill" [style.width.%]="percent()"></div>
    </div>
  `,
  styles: `
    :host { display: block; margin: 12px 0 16px; }
    .text { display: flex; justify-content: space-between; margin-bottom: 4px; }
    .track { height: 12px; border-radius: 6px; background: var(--resolved-track); overflow: hidden; }
    .fill { height: 100%; border-radius: 6px; background: var(--resolved); transition: width 0.4s ease; }
    @media (prefers-reduced-motion: reduce) { .fill { transition: none; } }
  `,
})
export class ResolutionBar {
  private readonly resolutions = inject(ResolutionState);
  protected readonly done = computed(() => this.resolutions.view()?.resolved.length ?? 0);
  protected readonly total = computed(() => this.resolutions.view()?.total ?? 0);
  protected readonly percent = computed(() => (this.total() ? (100 * this.done()) / this.total() : 0));
}
