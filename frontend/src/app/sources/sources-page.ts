import { Component, computed, inject, signal } from '@angular/core';
import { DecimalPipe } from '@angular/common';
import { HttpClient } from '@angular/common/http';
import { toSignal } from '@angular/core/rxjs-interop';

/** GET /api/assets (backend web/AssetView) */
interface Asset {
  scenario: string;
  referenceDate: string;
  code: string;
  businessFunction: string;
  vendor: string;
  product: string;
  version: string;
  cpe: string;
  exposure: string;
  criticality: string;
  cves: number;
}

/** GET /api/findings (backend web/FindingView) */
interface Finding {
  scenario: string;
  asset: string;
  cve: string;
  published: string;
  cvss: number | null;
  cvssSource: string | null;
  epss: number | null;
  percentile: number | null;
  kevDateAdded: string | null;
  kevAtT: boolean;
}

/**
 * The page of sprint 0: the scenario's assets with their products, and what NVD, EPSS and KEV say about their
 * CVEs. Moved here from the root component when the panel (S1-10) became the main page.
 */
@Component({
  selector: 'app-sources-page',
  imports: [DecimalPipe],
  template: `
    <p class="hint">Datos guardados por la prueba de las fuentes (comando <code>poc</code>).</p>

    <label class="filter">
      Escenario
      <select (change)="selectScenario($event)">
        <option value="">Todos</option>
        @for (s of scenarios(); track s) {
          <option [value]="s">{{ s }}</option>
        }
      </select>
    </label>

    <h2>Activos y productos ({{ shownAssets().length }})</h2>
    <table>
      <thead>
        <tr>
          <th>Escenario</th><th>T</th><th>Activo</th><th>Función</th><th>Fabricante</th><th>Producto</th>
          <th>Versión</th><th>Exposición</th><th>Criticidad</th><th class="num">CVE antes de T</th>
        </tr>
      </thead>
      <tbody>
        @for (a of shownAssets(); track a.scenario + a.code) {
          <tr>
            <td>{{ a.scenario }}</td><td>{{ a.referenceDate }}</td><td>{{ a.code }}</td>
            <td>{{ a.businessFunction }}</td><td>{{ a.vendor }}</td><td>{{ a.product }}</td>
            <td>{{ a.version }}</td><td>{{ a.exposure }}</td><td>{{ a.criticality }}</td>
            <td class="num">{{ a.cves }}</td>
          </tr>
        } @empty {
          <tr><td colspan="10">Sin datos. ¿Está arrancado el backend y se ha ejecutado <code>poc</code>?</td></tr>
        }
      </tbody>
    </table>

    <h2>CVE de cada activo ({{ shownFindings().length }})</h2>
    <table>
      <thead>
        <tr>
          <th>Escenario</th><th>Activo</th><th>CVE</th><th>Publicada</th><th class="num">CVSS</th><th>Fuente CVSS</th>
          <th class="num">EPSS en T</th><th class="num">Percentil</th><th>KEV</th>
        </tr>
      </thead>
      <tbody>
        @for (f of shownFindings(); track f.scenario + f.asset + f.cve) {
          <tr>
            <td>{{ f.scenario }}</td>
            <td>{{ f.asset }}</td>
            <td><a [href]="'https://nvd.nist.gov/vuln/detail/' + f.cve" target="_blank">{{ f.cve }}</a></td>
            <td>{{ f.published }}</td>
            <td class="num">{{ f.cvss ?? '-' }}</td>
            <td>{{ f.cvssSource ?? 'sin CVSS 3.1' }}</td>
            <td class="num">{{ f.epss === null ? '-' : (f.epss | number: '1.5-5') }}</td>
            <td class="num">{{ f.percentile === null ? '-' : (f.percentile | number: '1.3-3') }}</td>
            <td>
              @if (f.kevDateAdded) {
                <span [class]="f.kevAtT ? 'kev' : 'kev after'">
                  {{ f.kevAtT ? 'en T' : 'después de T' }} ({{ f.kevDateAdded }})
                </span>
              }
            </td>
          </tr>
        }
      </tbody>
    </table>
  `,
})
export class SourcesPage {
  private readonly http = inject(HttpClient);

  protected readonly assets = toSignal(this.http.get<Asset[]>('/api/assets'), { initialValue: [] });
  protected readonly findings = toSignal(this.http.get<Finding[]>('/api/findings'), { initialValue: [] });

  /** Scenario chosen in the selector; '' shows them all. */
  protected readonly selected = signal('');

  protected readonly scenarios = computed(() => [...new Set(this.assets().map((a) => a.scenario))]);
  protected readonly shownAssets = computed(() =>
    this.selected() ? this.assets().filter((a) => a.scenario === this.selected()) : this.assets(),
  );
  protected readonly shownFindings = computed(() =>
    this.selected() ? this.findings().filter((f) => f.scenario === this.selected()) : this.findings(),
  );

  protected selectScenario(event: Event): void {
    this.selected.set((event.target as HTMLSelectElement).value);
  }
}
