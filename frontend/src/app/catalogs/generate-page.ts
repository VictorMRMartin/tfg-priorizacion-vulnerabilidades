import { Component, DestroyRef, computed, inject, signal } from '@angular/core';
import { DecimalPipe } from '@angular/common';
import { HttpErrorResponse } from '@angular/common/http';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { ActivatedRoute, Router, RouterLink } from '@angular/router';
import { MatButtonModule } from '@angular/material/button';
import { MatButtonToggleModule } from '@angular/material/button-toggle';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatInputModule } from '@angular/material/input';
import { MatPaginatorModule, PageEvent } from '@angular/material/paginator';
import { MatProgressBarModule } from '@angular/material/progress-bar';
import { MatTableModule } from '@angular/material/table';
import { Subscription, switchMap, takeWhile, timer } from 'rxjs';

import { layerLabel } from '../shared/badges';
import { ScenarioState } from '../shared/scenario-state';
import {
  CatalogPreview,
  GenerationApi,
  GenerationRequest,
  LoadStatus,
  LoadStep,
  PreviewLayer,
  Profile,
} from './generation-api';

const LEVELS: Record<string, string> = { VERY_LOW: 'MB', LOW: 'B', MEDIUM: 'M', HIGH: 'A', VERY_HIGH: 'MA' };
const ZONES: Record<string, string> = { DMZ: 'DMZ / Internet', LAN: 'LAN', ISOLATED: 'Aislado' };

/** The first day with EPSS scores: T can be no earlier (backend CatalogGenerationQuery). */
const FIRST_EPSS_DAY = '2021-04-14';

/** A catalogue code names its folder in scenarios/ (backend CatalogGenerationQuery). */
const CODE = /^[a-z0-9][a-z0-9-]{0,39}$/;

/** The steps of a load, in order, as the page names them. */
const STEPS: { step: LoadStep; label: string }[] = [
  { step: 'GENERATE', label: 'Generar el catálogo y escribir escenario.json' },
  { step: 'NVD', label: 'Preguntar a NVD por las CVE de cada CPE' },
  { step: 'EPSS', label: 'Leer el EPSS del día T' },
  { step: 'KEV', label: 'Leer el catálogo KEV' },
  { step: 'SAVE', label: 'Guardar en la base de datos' },
];

type Kind = 'Equipo' | 'Firmware' | 'Sistema' | 'Programa';

/** A device of the preview, its layers sorted by what they are. */
interface DeviceRow {
  code: string;
  label: string;
  layers: Record<Kind, PreviewLayer[]>;
  text: string;
}

/**
 * S2-1 Generar catálogo (RF-35, RF-24): choose a profile, a seed and a day T, see the catalogue it gives (each
 * device with its layers and CPE) and save it under a code; the load runs in the background and the page follows
 * its steps.
 */
@Component({
  selector: 'app-generate-page',
  imports: [
    DecimalPipe,
    RouterLink,
    MatButtonModule,
    MatButtonToggleModule,
    MatFormFieldModule,
    MatInputModule,
    MatPaginatorModule,
    MatProgressBarModule,
    MatTableModule,
  ],
  template: `
    <p class="small"><a routerLink="/catalogos">← Catálogos</a></p>
    <h2>Generar catálogo</h2>
    <p class="hint">
      Genera la organización de un perfil para un día T (sus equipos y, en cada uno, firmware, sistema y programas,
      con su CPE) y la carga con las CVE de NVD, el EPSS de ese día y el catálogo KEV. Nada se guarda hasta pulsar
      «Guardar y cargar».
    </p>

    <section class="card">
      <div class="title-row">
        <h3>1. Perfil</h3>
        <a mat-button routerLink="/perfiles">Crear o editar perfiles</a>
      </div>
      @if (profilesError()) {
        <p class="error">{{ profilesError() }}</p>
      }
      <mat-button-toggle-group class="profiles" [value]="profileCode()" (change)="chooseProfile($event.value)"
        aria-label="Perfil">
        @for (p of profiles(); track p.code) {
          <mat-button-toggle [value]="p.code">{{ p.name }} · {{ p.devices }} equipos</mat-button-toggle>
        }
      </mat-button-toggle-group>
      @if (profile(); as p) {
        <p class="hint profile-summary">{{ p.summary }}.</p>
        <p>
          @for (g of p.groups; track $index) {
            <span class="tag">{{ g.count }} × {{ g.label }}</span>
          }
        </p>
      }
    </section>

    @if (profile(); as p) {
      <section class="card">
        <h3>2. Semilla y día T</h3>
        <div class="table-tools">
          <mat-form-field appearance="outline" subscriptSizing="dynamic" class="seed">
            <mat-label>Semilla</mat-label>
            <input matInput type="number" min="0" step="1" [value]="seed() ?? ''"
              (input)="setSeed($any($event.target).value)" />
          </mat-form-field>
          <button mat-button type="button" (click)="randomSeed()">Otra al azar</button>
          <mat-form-field appearance="outline" subscriptSizing="dynamic">
            <mat-label>Día T</mat-label>
            <input matInput type="date" [min]="firstDay" [max]="today" [value]="t() ?? ''"
              (change)="setT($any($event.target).value)" />
          </mat-form-field>
          <button mat-button type="button" (click)="resetToProfile()"
            [disabled]="seed() === p.seed && t() === p.referenceDate">Los del perfil ({{ p.seed }}, {{ p.referenceDate }})</button>
        </div>
        <p class="hint small">
          La misma semilla y el mismo T dan siempre el mismo catálogo. Otra semilla sortea otros modelos, sistemas y
          programas; otro T cambia las versiones (las que había ese día) y deja fuera las CVE publicadas después. T va
          del {{ firstDay }} (primeras puntuaciones EPSS) a hoy.
        </p>
        <button mat-flat-button type="button" (click)="doPreview()" [disabled]="previewing()">
          Vista previa
        </button>
        @if (previewing()) {
          <mat-progress-bar mode="indeterminate" class="bar" />
          <p class="hint small">
            Generando… La primera vez de cada día pregunta a NVD por el diccionario CPE y puede tardar unos minutos;
            después es inmediato.
          </p>
        }
        @if (previewError()) {
          <p class="error">{{ previewError() }}</p>
        }
      </section>
    }

    @if (preview(); as v) {
      <section class="card">
        <h3>3. Vista previa: {{ v.name }}</h3>
        @if (!previewCurrent()) {
          <p class="filter-note">
            Has cambiado el perfil, la semilla o T: vuelve a pulsar «Vista previa».
          </p>
        }
        <p>
          T = {{ v.referenceDate }} · semilla {{ v.seed }} · {{ v.devices.length | number }} equipos ·
          {{ v.components | number }} componentes · {{ v.services.length }} servicios
        </p>

        <h4>Servicios</h4>
        <div class="mat-elevation-z1 table-card">
          <table mat-table [dataSource]="v.services">
            <ng-container matColumnDef="name">
              <th mat-header-cell *matHeaderCellDef>Servicio</th>
              <td mat-cell *matCellDef="let s"><b>{{ s.code }}</b> {{ s.name }}</td>
            </ng-container>
            <ng-container matColumnDef="value">
              <th mat-header-cell *matHeaderCellDef>C · I · D</th>
              <td mat-cell *matCellDef="let s">
                {{ levels[s.confidentiality] }} · {{ levels[s.integrity] }} · {{ levels[s.availability] }}
              </td>
            </ng-container>
            <ng-container matColumnDef="exposure">
              <th mat-header-cell *matHeaderCellDef>Zona</th>
              <td mat-cell *matCellDef="let s">{{ zones[s.exposure] ?? s.exposure }}</td>
            </ng-container>
            <ng-container matColumnDef="components">
              <th mat-header-cell *matHeaderCellDef class="num" title="Los que usa directamente">Componentes</th>
              <td mat-cell *matCellDef="let s" class="num">{{ s.components }}</td>
            </ng-container>
            <tr mat-header-row *matHeaderRowDef="serviceColumns"></tr>
            <tr mat-row *matRowDef="let s; columns: serviceColumns"></tr>
          </table>
        </div>

        <h4>Equipos y sus capas</h4>
        <div class="table-tools">
          <mat-form-field appearance="outline" subscriptSizing="dynamic" class="grow">
            <mat-label>Filtrar equipos</mat-label>
            <input matInput (input)="setFilter($any($event.target).value)" placeholder="Puesto 12, Latitude, windows_11…" />
          </mat-form-field>
          <span class="muted">{{ filtered().length | number }} de {{ rows().length | number }} equipos</span>
        </div>
        <div class="mat-elevation-z1 table-card devices">
          <table mat-table [dataSource]="pageRows()">
            <ng-container matColumnDef="device">
              <th mat-header-cell *matHeaderCellDef>Equipo</th>
              <td mat-cell *matCellDef="let d"><b>{{ d.label }}</b><br /><span class="muted small">{{ d.code }}</span></td>
            </ng-container>
            @for (kind of kinds; track kind) {
              <ng-container [matColumnDef]="kind">
                <th mat-header-cell *matHeaderCellDef><span class="layer layer-{{ kind }}">{{ kindHeaders[kind] }}</span></th>
                <td mat-cell *matCellDef="let d">
                  @for (l of d.layers[kind]; track l.code) {
                    <div class="layer-cell" [title]="(l.versionSource ? 'Versión según ' + l.versionSource : '')">
                      <div>{{ l.name }}</div>
                      <div class="cpe">{{ l.cpe }}</div>
                    </div>
                  } @empty {
                    <span class="muted">—</span>
                  }
                </td>
              </ng-container>
            }
            <tr mat-header-row *matHeaderRowDef="deviceColumns; sticky: true"></tr>
            <tr mat-row *matRowDef="let d; columns: deviceColumns"></tr>
            <tr class="mat-mdc-row" *matNoDataRow>
              <td class="mat-mdc-cell" [attr.colspan]="deviceColumns.length">Ningún equipo con ese texto.</td>
            </tr>
          </table>
        </div>
        @if (filtered().length > pageSize()) {
          <mat-paginator [length]="filtered().length" [pageSize]="pageSize()" [pageIndex]="page()"
            [pageSizeOptions]="[10, 25, 50]" showFirstLastButtons (page)="onPage($event)" />
        }

        <h3>4. Guardar y cargar</h3>
        <div class="table-tools">
          <mat-form-field appearance="outline" subscriptSizing="dynamic" class="code">
            <mat-label>Código del catálogo</mat-label>
            <input matInput [value]="code()" (input)="code.set($any($event.target).value.trim())" maxlength="40" />
          </mat-form-field>
          @if (code() !== v.code) {
            <button mat-button type="button" (click)="code.set(v.code)">El propuesto ({{ v.code }})</button>
          }
        </div>
        @if (codeError()) {
          <p class="error small">{{ codeError() }}</p>
        } @else if (codeExists()) {
          <p class="filter-note">Ya hay un catálogo «{{ code() }}» cargado: al guardar, este lo sustituye.</p>
        }
        <p class="hint">
          Escribe <code>scenarios/{{ code() }}/escenario.json</code> y carga el catálogo: pregunta a NVD por cada CPE
          (unos segundos por petición; lo ya preguntado hoy no se repite), lee el EPSS del día T y el catálogo KEV, y
          lo guarda. Puedes seguir usando la aplicación mientras tanto.
        </p>
        <button mat-flat-button type="button" (click)="doLoad()"
          [disabled]="!previewCurrent() || running() || codeError() !== null">
          Guardar y cargar
        </button>
        @if (loadError()) {
          <p class="error">{{ loadError() }}</p>
        }
      </section>
    }

    @if (load(); as l) {
      <section class="card load">
        <h3>Carga de «{{ l.scenario ?? l.profile }}»</h3>
        <ol class="steps">
          @for (s of steps; track s.step; let i = $index) {
            <li [class]="stepState(l, i)">
              <span class="mark">{{ marks[stepState(l, i)] }}</span>
              {{ s.label }}
              @if (s.step === 'NVD' && l.total > 1 && stepState(l, i) !== 'pending') {
                <span class="muted">· {{ l.done | number }} de {{ l.total | number }} componentes</span>
              }
            </li>
          }
        </ol>
        @if (l.state === 'RUNNING') {
          <mat-progress-bar class="bar" [mode]="l.step === 'NVD' ? 'determinate' : 'indeterminate'"
            [value]="l.total ? (100 * l.done) / l.total : 0" />
        } @else if (l.state === 'DONE') {
          <p>
            Cargado: {{ l.components | number }} componentes, {{ l.cves | number }} CVE y
            {{ l.findings | number }} hallazgos.
          </p>
          <button mat-flat-button type="button" (click)="open(l.scenario!)">Trabajar con «{{ l.scenario }}»</button>
        } @else {
          <p class="error">No se pudo cargar: {{ l.error }}</p>
        }
      </section>
    }
  `,
  styles: `
    .card { background: #fff; border-radius: 8px; padding: 8px 16px 16px; margin-bottom: 16px; max-width: 1400px; }
    .card h3 { margin: 8px 0; }
    .card h4 { margin: 16px 0 6px; }
    .profile-summary { margin-top: 12px; }
    .title-row { display: flex; align-items: center; gap: 16px; }
    .profiles { flex-wrap: wrap; }
    .seed { width: 160px; }
    .code { width: 320px; }
    .bar { margin-top: 12px; max-width: 600px; }
    .devices { max-height: 60vh; }
    .devices table { table-layout: fixed; }
    .devices td { vertical-align: top; }
    .mat-column-device { width: 13%; }
    .mat-column-Equipo, .mat-column-Firmware, .mat-column-Sistema { width: 18%; }
    .mat-column-Programa { width: 33%; }
    .layer-cell { padding: 2px 0; }
    .layer-cell + .layer-cell { border-top: 1px dashed #e3e3e3; }
    .steps { list-style: none; padding: 0; margin: 8px 0; }
    .steps li { padding: 3px 0; color: #999; }
    .steps li.done { color: #222; }
    .steps li.running { color: #1f5fa8; font-weight: 600; }
    .steps li.failed { color: #a11; font-weight: 600; }
    .mark { display: inline-block; width: 1.4em; }
    code { font-size: 12px; }
  `,
})
export class GeneratePage {
  private readonly api = inject(GenerationApi);
  private readonly state = inject(ScenarioState);
  private readonly router = inject(Router);
  private readonly route = inject(ActivatedRoute);
  private readonly destroyRef = inject(DestroyRef);

  protected readonly levels = LEVELS;
  protected readonly zones = ZONES;
  protected readonly steps = STEPS;
  protected readonly kinds: Kind[] = ['Equipo', 'Firmware', 'Sistema', 'Programa'];
  protected readonly kindHeaders: Record<Kind, string> = {
    Equipo: 'Modelo',
    Firmware: 'Firmware',
    Sistema: 'Sistema',
    Programa: 'Programas',
  };
  protected readonly deviceColumns = ['device', ...this.kinds];
  protected readonly serviceColumns = ['name', 'value', 'exposure', 'components'];
  protected readonly marks: Record<string, string> = { done: '✓', running: '…', failed: '✗', pending: '·' };
  protected readonly firstDay = FIRST_EPSS_DAY;
  protected readonly today = new Date().toISOString().slice(0, 10);

  protected readonly profiles = signal<Profile[]>([]);
  protected readonly profilesError = signal<string | null>(null);
  protected readonly profileCode = signal<string | null>(null);
  protected readonly profile = computed(() => this.profiles().find((p) => p.code === this.profileCode()) ?? null);
  protected readonly seed = signal<number | null>(null);
  protected readonly t = signal<string | null>(null);

  protected readonly preview = signal<CatalogPreview | null>(null);
  protected readonly previewing = signal(false);
  protected readonly previewError = signal<string | null>(null);
  /** What the preview shown was made with: saving generates exactly that. */
  private readonly previewedWith = signal<GenerationRequest | null>(null);
  protected readonly previewCurrent = computed(
    () =>
      this.preview()?.profile === this.profileCode() &&
      JSON.stringify(this.previewedWith()) === JSON.stringify(this.request()),
  );

  /** The code to save the catalogue under: the one the preview proposes, or one written here. */
  protected readonly code = signal('');
  protected readonly codeError = computed(() => {
    const code = this.code();
    if (!CODE.test(code)) {
      return 'El código solo puede llevar minúsculas sin tilde, cifras y guiones (hasta 40), y no empezar por guion.';
    }
    return code === 'perfiles' ? '«perfiles» es la carpeta de los perfiles: elige otro código.' : null;
  });
  protected readonly codeExists = computed(() => this.state.scenarios().some((s) => s.code === this.code()));

  protected readonly filter = signal('');
  protected readonly page = signal(0);
  protected readonly pageSize = signal(10);
  protected readonly rows = computed(() => (this.preview()?.devices ?? []).map((d) => deviceRow(d.code, d.label, d.layers)));
  protected readonly filtered = computed(() => {
    const text = this.filter().trim().toLowerCase();
    return text ? this.rows().filter((r) => r.text.includes(text)) : this.rows();
  });
  protected readonly pageRows = computed(() =>
    this.filtered().slice(this.page() * this.pageSize(), (this.page() + 1) * this.pageSize()),
  );

  protected readonly load = signal<LoadStatus | null>(null);
  protected readonly loadError = signal<string | null>(null);
  protected readonly running = computed(() => this.load()?.state === 'RUNNING');
  private polling?: Subscription;

  constructor() {
    this.api
      .profiles()
      .pipe(takeUntilDestroyed())
      .subscribe({
        next: (profiles) => {
          this.profiles.set(profiles);
          // The page «Perfiles» links here with the profile to generate (S2-4)
          const wanted = this.route.snapshot.queryParamMap.get('perfil');
          const chosen = profiles.find((p) => p.code === wanted) ?? profiles[0];
          if (chosen) {
            this.chooseProfile(chosen.code);
          }
        },
        error: (e) => this.profilesError.set(message(e)),
      });
    // A load started before (from this page or another tab) is followed again
    this.api
      .loads()
      .pipe(takeUntilDestroyed())
      .subscribe({
        next: (loads) => {
          if (loads[0]?.state === 'RUNNING') {
            this.load.set(loads[0]);
            this.follow(loads[0].id);
          }
        },
        error: () => {},
      });
    this.destroyRef.onDestroy(() => this.polling?.unsubscribe());
  }

  protected chooseProfile(code: string): void {
    const profile = this.profiles().find((p) => p.code === code);
    this.profileCode.set(code);
    this.seed.set(profile?.seed ?? null);
    this.t.set(profile?.referenceDate ?? null);
  }

  protected setSeed(value: string): void {
    this.seed.set(value === '' ? null : Math.max(0, Math.trunc(Number(value))));
  }

  protected randomSeed(): void {
    this.seed.set(Math.floor(Math.random() * 1000));
  }

  protected setT(value: string): void {
    this.t.set(value || null);
  }

  /** Back to the profile's seed and T. */
  protected resetToProfile(): void {
    const profile = this.profile();
    this.seed.set(profile?.seed ?? null);
    this.t.set(profile?.referenceDate ?? null);
  }

  protected setFilter(text: string): void {
    this.filter.set(text);
    this.page.set(0);
  }

  protected onPage(event: PageEvent): void {
    this.page.set(event.pageIndex);
    this.pageSize.set(event.pageSize);
  }

  protected doPreview(): void {
    const code = this.profileCode();
    if (!code) {
      return;
    }
    const request = this.request();
    const t = request.referenceDate;
    if (t && (t < FIRST_EPSS_DAY || t > this.today)) {
      this.previewError.set(`El día T tiene que estar entre el ${FIRST_EPSS_DAY} (primeras puntuaciones EPSS) y hoy.`);
      return;
    }
    this.previewing.set(true);
    this.previewError.set(null);
    this.api.preview(code, request).subscribe({
      next: (preview) => {
        this.preview.set(preview);
        this.previewedWith.set(request);
        this.code.set(preview.code);
        this.filter.set('');
        this.page.set(0);
        this.previewing.set(false);
      },
      error: (e) => {
        this.previewError.set(message(e));
        this.previewing.set(false);
      },
    });
  }

  protected doLoad(): void {
    const preview = this.preview();
    const request = this.previewedWith();
    if (!preview || !request) {
      return;
    }
    this.loadError.set(null);
    this.api.load(preview.profile, { ...request, code: this.code() }).subscribe({
      next: (status) => {
        this.load.set(status);
        this.follow(status.id);
      },
      error: (e) => this.loadError.set(message(e)),
    });
  }

  /** Done, running, failed or pending: where step i is in the load. */
  protected stepState(load: LoadStatus, i: number): 'done' | 'running' | 'failed' | 'pending' {
    if (load.state === 'DONE') {
      return 'done';
    }
    const at = STEPS.findIndex((s) => s.step === load.step);
    if (i < at) {
      return 'done';
    }
    if (i > at) {
      return 'pending';
    }
    return load.state === 'FAILED' ? 'failed' : 'running';
  }

  protected open(code: string): void {
    this.state.select(code);
    this.router.navigate(['/catalogos']);
  }

  /** The seed and T asked for, each the profile's when left empty. */
  private request(): GenerationRequest {
    const profile = this.profile();
    return {
      seed: this.seed() ?? profile?.seed ?? null,
      referenceDate: this.t() ?? profile?.referenceDate ?? null,
      code: null,
    };
  }

  /** Asks every 2 s where the load is, until it is over; then reads the list of catalogues again. */
  private follow(id: number): void {
    this.polling?.unsubscribe();
    this.polling = timer(2000, 2000)
      .pipe(
        switchMap(() => this.api.status(id)),
        takeWhile((status) => status.state === 'RUNNING', true),
      )
      .subscribe({
        next: (status) => {
          this.load.set(status);
          if (status.state === 'DONE') {
            this.state.reload();
          }
        },
        error: (e) => this.loadError.set(message(e)),
      });
  }
}

/** The layers of a device sorted into equipo, firmware, sistema and programas, and the text the filter looks in. */
function deviceRow(code: string, label: string, layers: PreviewLayer[]): DeviceRow {
  const types = new Map(layers.map((l) => [l.code, l.type]));
  const byKind: Record<Kind, PreviewLayer[]> = { Equipo: [], Firmware: [], Sistema: [], Programa: [] };
  for (const l of layers) {
    byKind[layerLabel(l.type, l.cpe, l.runsOn ? types.get(l.runsOn) : null) as Kind].push(l);
  }
  const text = [label, code, ...layers.flatMap((l) => [l.name, l.cpe])].join(' ').toLowerCase();
  return { code, label, layers: byKind, text };
}

/** What went wrong, in words for the page; the backend's own message (in English) goes as the technical detail. */
function message(e: unknown): string {
  if (e instanceof HttpErrorResponse) {
    const detail = e.error?.message ?? e.message;
    switch (e.status) {
      case 0:
        return 'El backend no responde. ¿Está arrancado?';
      case 400:
        return (
          'No se puede generar el catálogo con ese día T: lo normal es que algún sistema o programa del perfil ' +
          `aún no tuviera una versión con soporte ese día (detalle: ${detail}).`
        );
      case 404:
        return 'Ese perfil no existe en scenarios/perfiles/.';
      case 409:
        return 'Ya hay una carga en marcha; espera a que acabe.';
      default:
        return `Error ${e.status} del backend (detalle: ${detail}).`;
    }
  }
  return String(e);
}
