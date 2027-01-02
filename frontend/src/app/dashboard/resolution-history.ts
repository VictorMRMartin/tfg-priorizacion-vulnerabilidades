import { Component, computed, inject } from '@angular/core';
import { RouterLink } from '@angular/router';

import { ResolutionChange, ResolutionState } from '../shared/resolutions';
import { ResolutionChart } from './resolution-chart';

interface Day {
  name: string;
  changes: (ResolutionChange & { time: string })[];
}

/**
 * The history of the catalogue on the dashboard (S3-2, RF-38): how the number of resolved CVEs moved and, next to it,
 * every change with its date and time, the latest first. It keeps its height, so the page does not jump.
 */
@Component({
  selector: 'app-resolution-history',
  imports: [RouterLink, ResolutionChart],
  template: `
    @if (resolutions.view()?.changes; as changes) {
      @if (changes.length) {
        <app-resolution-chart [changes]="changes" />
        <div class="list">
          @for (day of days(); track day.name) {
            <h4>{{ day.name }}</h4>
            <ol>
              @for (c of day.changes; track c.at + c.cve) {
                <li>
                  <a [routerLink]="['/vulnerabilidades', c.cve]">
                    <time [attr.datetime]="c.at">{{ c.time }}</time>
                    <span class="mark" [class.done]="c.resolved">
                      <svg viewBox="0 0 16 16" aria-hidden="true">
                        @if (c.resolved) {
                          <path d="M3.5 8.5l3 3 6-6.5" />
                        } @else {
                          <path d="M4 6.2A4.6 4.6 0 1 1 3.4 9M4 2.8v3.4h3.4" />
                        }
                      </svg>
                    </span>
                    <span class="cve">{{ c.cve }}</span>
                    <span>{{ c.resolved ? 'Resuelta' : 'Reabierta' }}</span>
                  </a>
                </li>
              }
            </ol>
          }
        </div>
      } @else {
        <p class="muted">Todavía no hay cambios: pulsa el círculo de una CVE para marcarla como resuelta.</p>
      }
    }
  `,
  styles: `
    :host { display: grid; grid-template-columns: minmax(0, 1fr) 380px; gap: 16px; box-sizing: border-box; height: 176px;
      padding: 8px 16px; border-radius: 8px; background: #fff; box-shadow: 0 1px 3px rgb(0 0 0 / 10%); }
    p { grid-column: 1 / -1; place-self: center; margin: 0; }
    .list { height: 160px; overflow-y: auto; }
    h4 { position: sticky; top: 0; z-index: 1; margin: 0; padding: 2px 8px; background: #fff; font-size: 13px; }
    ol { list-style: none; margin: 0 0 8px; padding: 0; }
    li a { position: relative; display: grid; grid-template-columns: 40px 20px 130px 1fr; gap: 10px; align-items: center;
      padding: 4px 8px; border-radius: 6px; color: inherit; font-size: 14px; text-decoration: none; }
    li a:hover, li a:focus-visible { background: #e9eff6; }
    /* The line that joins the changes of a day, behind the marks */
    li a::before { content: ''; position: absolute; left: 67px; top: 0; bottom: 0; width: 2px; background: #d5dbe3; }
    li:first-child a::before { top: 50%; }
    li:last-child a::before { bottom: 50%; }
    time { color: #666; font-variant-numeric: tabular-nums; }
    .mark { position: relative; display: grid; place-items: center; box-sizing: border-box; width: 20px; height: 20px;
      border: 2px solid #8b97a5; border-radius: 50%; background: #fff; }
    .mark.done { border-color: var(--resolved); background: var(--resolved); }
    .mark svg { width: 12px; height: 12px; fill: none; stroke: #55606d; stroke-width: 1.8; stroke-linecap: round;
      stroke-linejoin: round; }
    .mark.done svg { stroke: #fff; stroke-width: 2.4; }
    .cve { font-weight: 600; }
    @media (max-width: 900px) {
      :host { grid-template-columns: minmax(0, 1fr); height: 352px; }
    }
  `,
})
export class ResolutionHistory {
  protected readonly resolutions = inject(ResolutionState);

  protected readonly days = computed<Day[]>(() => {
    const date = new Intl.DateTimeFormat('es-ES', { dateStyle: 'full' });
    const time = new Intl.DateTimeFormat('es-ES', { timeStyle: 'short' });
    const days: Day[] = [];
    for (const change of this.resolutions.view()?.changes ?? []) {
      const at = new Date(change.at);
      const name = date.format(at);
      if (days.at(-1)?.name !== name) {
        days.push({ name, changes: [] });
      }
      days.at(-1)!.changes.push({ ...change, time: time.format(at) });
    }
    return days;
  });
}
