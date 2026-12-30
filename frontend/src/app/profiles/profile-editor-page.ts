import { Component, computed, inject, signal } from '@angular/core';
import { HttpErrorResponse } from '@angular/common/http';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { ActivatedRoute, Router, RouterLink } from '@angular/router';
import { MatButtonModule } from '@angular/material/button';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatInputModule } from '@angular/material/input';
import { MatProgressBarModule } from '@angular/material/progress-bar';
import { MatSelectModule } from '@angular/material/select';
import { forkJoin } from 'rxjs';

import { GenerationApi, Profile } from '../catalogs/generation-api';
import { CatalogFunction, DeviceGroup, OrganizationProfile, ProfilesApi, ServiceSpec, Zone } from './profiles-api';

/** The first day with EPSS scores: T can be no earlier (backend CatalogGenerationQuery). */
const FIRST_EPSS_DAY = '2021-04-14';

/** A profile is named by its file (backend ProfileCheck); 'nuevo' is the address of a new one in this page. */
const CODE = /^[a-z0-9][a-z0-9-]{0,39}$/;

/** Where a blank profile takes what the page does not show: types of device, makers, systems, programs. */
const BLANK_BASE = 'pequena';

/** The most devices of one group (backend ProfileCheck.MAX_COUNT). */
const MAX_COUNT = 3000;

const SERVER = 'servidor';

const LEVELS = [
  { code: 'MB', name: 'muy bajo' },
  { code: 'B', name: 'bajo' },
  { code: 'M', name: 'medio' },
  { code: 'A', name: 'alto' },
  { code: 'MA', name: 'muy alto' },
];

const ZONES: { code: Zone; name: string }[] = [
  { code: 'DMZ', name: 'DMZ / Internet' },
  { code: 'LAN', name: 'LAN' },
  { code: 'ISOLATED', name: 'Aislado' },
];

/**
 * S2-4 Editor de perfiles (RF-37): a security manager describes the organization starting from a profile there is:
 * its servers (how many and which catalogue functions each has), its workstations and its services (what each uses,
 * its MAGERIT valuation and its zone). The page warns while the profile is written; saving checks it again and
 * generates its catalogue in memory, so a profile that cannot be generated is never saved.
 */
@Component({
  selector: 'app-profile-editor-page',
  imports: [RouterLink, MatButtonModule, MatFormFieldModule, MatInputModule, MatProgressBarModule, MatSelectModule],
  template: `
    <p class="small"><a routerLink="/perfiles">← Perfiles</a></p>
    @if (loadError()) {
      <p class="error">{{ loadError() }}</p>
    }
    @if (draft(); as p) {
      <h2>{{ isNew() ? 'Nuevo perfil' : 'Editar «' + original()?.name + '»' }}</h2>
      <p class="hint">
        @if (blank()) {
          Perfil en blanco: pon el nombre, los servidores con sus funciones, los puestos y los servicios.
        } @else {
          Hecho a partir de «{{ baseName() }}».
        }
        Los modelos, sistemas y versiones los sortea el generador con la semilla; aquí se decide qué hay. Lo que no se
        ve aquí (tipos de equipo, marcas, sistemas, programas de los puestos y retrasos de parcheo) se toma de
        «{{ baseName() }}».
      </p>
      @if (savedNow()) {
        <p class="ok">
          Guardado en <code>scenarios/perfiles/{{ p.code }}.json</code>. Ya sale en «Generar catálogo».
          <a mat-button routerLink="/catalogos/generar" [queryParams]="{ perfil: p.code }">Generar su catálogo</a>
        </p>
      }

      <section class="card">
        <h3>1. La organización</h3>
        <div class="row">
          <mat-form-field appearance="outline" subscriptSizing="dynamic" class="wide">
            <mat-label>Nombre</mat-label>
            <input matInput [value]="p.name" (input)="setName($any($event.target).value)" />
          </mat-form-field>
          <mat-form-field appearance="outline" subscriptSizing="dynamic" class="wide">
            <mat-label>Código (nombre del fichero)</mat-label>
            <input matInput [value]="p.code" [readonly]="!isNew()" (input)="setCode($any($event.target).value)" />
          </mat-form-field>
          <mat-form-field appearance="outline" subscriptSizing="dynamic">
            <mat-label>Día T</mat-label>
            <input matInput type="date" [min]="firstDay" [max]="today" [value]="p.referenceDate"
              (change)="setT($any($event.target).value)" />
          </mat-form-field>
          <mat-form-field appearance="outline" subscriptSizing="dynamic" class="narrow">
            <mat-label>Semilla</mat-label>
            <input matInput type="number" min="0" step="1" [value]="p.seed ?? ''"
              (input)="setSeed($any($event.target).value)" />
          </mat-form-field>
        </div>
        <mat-form-field appearance="outline" subscriptSizing="dynamic" class="full">
          <mat-label>Descripción (la primera frase sale en «Generar catálogo»)</mat-label>
          <input matInput [value]="p.description ?? ''"
            (input)="setDescription($any($event.target).value)" />
        </mat-form-field>
      </section>

      <section class="card">
        <h3>2. Servidores</h3>
        <p class="hint small">
          Cada grupo son servidores iguales: cuántos hay y qué funciones lleva cada uno. En cada función, elige el
          producto que usa tu empresa o deja «Aleatorio» para que lo sortee el generador. Entre corchetes, el
          tipo de activo de MAGERIT v3 de cada función (libro II), como [SW.std.dbms], gestor de bases de datos.
        </p>
        @for (g of p.devices; track $index; let i = $index) {
          @if (g.role === server) {
            <div class="row item">
              <mat-form-field appearance="outline" subscriptSizing="dynamic" class="wide">
                <mat-label>Nombre</mat-label>
                <input matInput [value]="g.label" (input)="setLabel(i, $any($event.target).value)" />
              </mat-form-field>
              <mat-form-field appearance="outline" subscriptSizing="dynamic" class="narrow">
                <mat-label>Cuántos</mat-label>
                <input matInput type="number" min="1" [max]="maxCount" [value]="g.count"
                  (input)="setCount(i, $any($event.target).value)" />
              </mat-form-field>
              <mat-form-field appearance="outline" subscriptSizing="dynamic" class="functions">
                <mat-label>Funciones</mat-label>
                <mat-select multiple [value]="g.functions ?? []"
                  (selectionChange)="setFunctions(i, $event.value)">
                  <mat-select-trigger>{{ functionNames(g.functions) }}</mat-select-trigger>
                  @for (f of functions(); track f.id) {
                    <mat-option [value]="f.id" [title]="mageritTitle(f)">
                      {{ f.name }} <span class="magerit">[{{ f.mageritType }}]</span>
                    </mat-option>
                  }
                </mat-select>
              </mat-form-field>
              <button mat-button type="button" (click)="removeDevice(i)" [disabled]="servers() === 1">Quitar</button>
              @if (g.functions?.length) {
                <div class="products">
                  @for (f of withChoice(g); track f.id) {
                    <mat-form-field appearance="outline" subscriptSizing="dynamic" class="product">
                      <mat-label>{{ f.name }}</mat-label>
                      <mat-select [value]="g.products?.[f.id] ?? ''" (selectionChange)="setProduct(i, f.id, $event.value)">
                        <mat-option value="">Aleatorio</mat-option>
                        @for (product of f.products; track product.key) {
                          <mat-option [value]="product.key">{{ product.name }}</mat-option>
                        }
                      </mat-select>
                    </mat-form-field>
                  }
                  @for (f of withoutChoice(g); track f.id) {
                    <span class="muted small">{{ f.name }}: {{ f.products[0].name }}</span>
                  }
                </div>
              }
            </div>
          }
        }
        <button mat-stroked-button type="button" (click)="addServer()" [disabled]="!serverTemplate">Añadir servidor</button>
      </section>

      <section class="card">
        <h3>3. Puestos de trabajo</h3>
        @for (g of p.devices; track $index; let i = $index) {
          @if (g.role !== server) {
            <div class="row item">
              <span class="group-name">{{ g.label }}</span>
              <mat-form-field appearance="outline" subscriptSizing="dynamic" class="narrow">
                <mat-label>Cuántos</mat-label>
                <input matInput type="number" min="1" [max]="maxCount" [value]="g.count"
                  (input)="setCount(i, $any($event.target).value)" />
              </mat-form-field>
              <span class="muted small">Sistema y programas como en «{{ baseName() }}» (Windows, Firefox y LibreOffice).</span>
            </div>
          }
        }
      </section>

      <section class="card">
        <h3>4. Servicios</h3>
        <p class="hint small">
          Lo que la organización da o usa. Cada servicio usa funciones de los servidores o todos los puestos; su
          valoración (C, I y D: confidencialidad, integridad y disponibilidad, de MAGERIT, de MB muy bajo a MA muy
          alto) y su zona entran en el riesgo de S3
          (riesgo MARISMA) y en S5 (BOD 26-04). Los controles de un servicio nuevo empiezan al 50 % y se cambian en el
          <a routerLink="/panel">panel</a> después de cargar el catálogo.
        </p>
        @for (s of p.services; track $index; let i = $index) {
          <div class="row item">
            <mat-form-field appearance="outline" subscriptSizing="dynamic" class="wide">
              <mat-label>Nombre</mat-label>
              <input matInput [value]="s.name" (input)="setServiceName(i, $any($event.target).value)" />
            </mat-form-field>
            <mat-form-field appearance="outline" subscriptSizing="dynamic" class="functions">
              <mat-label>Usa</mat-label>
              <mat-select multiple [value]="uses(s)" (selectionChange)="setUses(i, $event.value)">
                <mat-select-trigger>{{ usesNames(s) }}</mat-select-trigger>
                @for (r of roles(); track r.role) {
                  <mat-option [value]="'r:' + r.role">Todos los {{ r.label }}</mat-option>
                }
                @for (f of functions(); track f.id) {
                  <mat-option [value]="'f:' + f.id" [title]="mageritTitle(f)">
                    {{ f.name }} <span class="magerit">[{{ f.mageritType }}]</span>
                  </mat-option>
                }
              </mat-select>
            </mat-form-field>
            @for (dim of dimensions; track dim.key) {
              <mat-form-field appearance="outline" subscriptSizing="dynamic" class="level">
                <mat-label>{{ dim.label }}</mat-label>
                <!-- panelWidth "": the list is as wide as its longest option, not as the narrow field -->
                <mat-select [value]="s[dim.key]" panelWidth="" (selectionChange)="setLevel(i, dim.key, $event.value)">
                  <mat-select-trigger>{{ s[dim.key] }}</mat-select-trigger>
                  @for (l of levels; track l.code) {
                    <mat-option [value]="l.code">{{ l.code }} · {{ l.name }}</mat-option>
                  }
                </mat-select>
              </mat-form-field>
            }
            <mat-form-field appearance="outline" subscriptSizing="dynamic" class="zone">
              <mat-label>Zona</mat-label>
              <mat-select [value]="s.exposure" panelWidth="" (selectionChange)="setZone(i, $event.value)">
                @for (z of zones; track z.code) {
                  <mat-option [value]="z.code">{{ z.name }}</mat-option>
                }
              </mat-select>
            </mat-form-field>
            <button mat-button type="button" (click)="removeService(i)" [disabled]="p.services.length === 1">Quitar</button>
          </div>
        }
        <button mat-stroked-button type="button" (click)="addService()">Añadir servicio</button>
      </section>

      <section class="card">
        <h3>5. Comprobar y guardar</h3>
        @for (problem of check().problems; track $index) {
          <p class="error small">✗ {{ problem }}</p>
        }
        @for (warning of check().warnings; track $index) {
          <p class="warning small">! {{ warning }}</p>
        }
        @if (!check().problems.length && !check().warnings.length) {
          <p class="ok small">✓ Todo cuadra: cada servicio usa algo que hay y cada función de un servidor la usa algún servicio.</p>
        }
        <p class="hint small">
          Al guardar se genera su catálogo en memoria con su semilla y su T, para no guardar un perfil que no se pueda
          generar (la primera vez de cada día pregunta a NVD y puede tardar un poco).
        </p>
        <button mat-flat-button type="button" (click)="save()" [disabled]="saving() || check().problems.length > 0">
          Guardar perfil
        </button>
        @if (saving()) {
          <mat-progress-bar mode="indeterminate" class="bar" />
        }
        @if (saveError()) {
          <p class="error">{{ saveError() }}</p>
        }
      </section>
    }
  `,
  styles: `
    .card { background: #fff; border-radius: 8px; padding: 8px 16px 16px; margin-bottom: 16px; max-width: 1400px; }
    .card h3 { margin: 8px 0; }
    /* Room above each box for its label, which sits on the border */
    .row { display: flex; flex-wrap: wrap; gap: 18px 12px; align-items: center; margin-bottom: 18px; }
    .item { padding: 12px 0 4px; margin-bottom: 4px; border-bottom: 1px dashed #e3e3e3; }
    .wide { width: 240px; }
    .narrow { width: 110px; }
    .functions { flex: 1; min-width: 260px; }
    /* The products of a server, in their own line under its functions */
    .products { flex-basis: 100%; display: flex; flex-wrap: wrap; gap: 14px 12px; align-items: center; margin-bottom: 8px; }
    .product { width: 230px; }
    .magerit { margin-left: 6px; color: #667; font-size: 12px; font-family: ui-monospace, Consolas, monospace; }
    .level { width: 92px; }
    .zone { width: 175px; }
    .full { width: 100%; }
    .group-name { min-width: 160px; font-weight: 600; }
    .bar { margin-top: 12px; max-width: 600px; }
    .ok { color: #1b6e2f; }
    .warning { color: #8a5a00; }
    p.small { margin: 4px 0; }
  `,
})
export class ProfileEditorPage {
  private readonly api = inject(ProfilesApi);
  private readonly generation = inject(GenerationApi);
  private readonly route = inject(ActivatedRoute);
  private readonly router = inject(Router);

  protected readonly server = SERVER;
  protected readonly maxCount = MAX_COUNT;
  protected readonly levels = LEVELS;
  protected readonly zones = ZONES;
  protected readonly firstDay = FIRST_EPSS_DAY;
  protected readonly today = new Date().toISOString().slice(0, 10);
  protected readonly dimensions: { key: 'c' | 'i' | 'd'; label: string }[] = [
    { key: 'c', label: 'C' },
    { key: 'i', label: 'I' },
    { key: 'd', label: 'D' },
  ];

  /** The profile being written, and the one it was when the page opened (null for a new one). */
  protected readonly draft = signal<OrganizationProfile | null>(null);
  protected readonly original = signal<OrganizationProfile | null>(null);
  protected readonly isNew = computed(() => this.original() === null);
  /** A new profile started blank, not as a copy. */
  protected readonly blank = signal(false);
  protected readonly functions = signal<CatalogFunction[]>([]);
  private readonly profiles = signal<Profile[]>([]);
  /** A server of the profile copied, for the servers added: its types, makers and systems. */
  protected serverTemplate: DeviceGroup | null = null;
  /** The code follows the name until it is written by hand. */
  private codeWritten = false;

  protected readonly loadError = signal<string | null>(null);
  protected readonly saving = signal(false);
  protected readonly saveError = signal<string | null>(null);
  protected readonly savedNow = signal(false);

  protected readonly baseName = computed(() => {
    const based = this.draft()?.basedOn;
    return this.profiles().find((p) => p.code === based)?.name ?? based ?? '';
  });
  protected readonly servers = computed(() => this.draft()?.devices.filter((g) => g.role === SERVER).length ?? 0);
  /** The roles of the devices that are not servers: a service can use all of them ("Todos los puestos"). */
  protected readonly roles = computed(() =>
    (this.draft()?.devices ?? [])
      .filter((g) => g.role !== SERVER)
      .map((g) => ({ role: g.role, label: g.label.toLowerCase() + 's' })),
  );
  protected readonly check = computed(() => check(this.draft(), this.original(), this.functions(), this.profiles()));

  constructor() {
    const code = this.route.snapshot.paramMap.get('code');
    const from = this.route.snapshot.queryParamMap.get('desde');
    // With no profile to copy, a blank one: what the page does not show comes from the small company
    this.blank.set(!code && !from);
    this.savedNow.set(this.route.snapshot.queryParamMap.has('guardado'));
    forkJoin({
      functions: this.api.functions(),
      profiles: this.generation.profiles(),
      profile: this.api.profile(code ?? from ?? BLANK_BASE),
    })
      .pipe(takeUntilDestroyed())
      .subscribe({
        next: ({ functions, profiles, profile }) => {
          this.functions.set(functions);
          this.profiles.set(profiles);
          this.serverTemplate = profile.devices.find((g) => g.role === SERVER) ?? null;
          if (code) {
            this.original.set(profile);
            this.draft.set(structuredClone(profile));
          } else if (this.blank()) {
            const server = this.serverTemplate;
            this.draft.set({
              ...structuredClone(profile),
              code: '',
              name: '',
              basedOn: profile.code,
              description: '',
              devices: [
                ...(server ? [{ ...structuredClone(server), label: 'Servidor 1', count: 1, functions: [], products: {} }] : []),
                ...profile.devices.filter((g) => g.role !== SERVER).map((g) => ({ ...structuredClone(g), count: 10 })),
              ],
              services: [emptyService()],
            });
          } else {
            const name = `Copia de ${profile.name}`;
            this.draft.set({
              ...structuredClone(profile),
              code: slug(name),
              name,
              basedOn: profile.code,
              description: `Perfil basado en «${profile.name}».`,
            });
          }
        },
        error: (e) => this.loadError.set(message(e, 'cargar el perfil')),
      });
  }

  /** Changes a copy of the draft, so the page sees a new value. */
  protected edit(change: (draft: OrganizationProfile) => void): void {
    const draft = this.draft();
    if (draft) {
      const copy = structuredClone(draft);
      change(copy);
      this.draft.set(copy);
      this.savedNow.set(false);
    }
  }

  protected setName(name: string): void {
    this.edit((d) => {
      d.name = name;
      if (this.isNew() && !this.codeWritten) {
        d.code = slug(name);
      }
    });
  }

  protected setCode(code: string): void {
    this.codeWritten = true;
    this.edit((d) => (d.code = code));
  }

  protected setSeed(value: string): void {
    this.edit((d) => (d.seed = value === '' ? null : Math.max(0, Math.trunc(Number(value)))));
  }

  protected setT(value: string): void {
    this.edit((d) => (d.referenceDate = value));
  }

  protected setDescription(value: string): void {
    this.edit((d) => (d.description = value));
  }

  protected setLabel(i: number, label: string): void {
    this.edit((d) => (d.devices[i].label = label));
  }

  protected setCount(i: number, value: string): void {
    this.edit((d) => (d.devices[i].count = value === '' ? 0 : Math.trunc(Number(value))));
  }

  protected setFunctions(i: number, functions: string[]): void {
    this.edit((d) => {
      const g = d.devices[i];
      g.functions = functions;
      // A function taken away takes its product with it
      g.products = Object.fromEntries(Object.entries(g.products ?? {}).filter(([f]) => functions.includes(f)));
    });
  }

  /** S3-1: the product of a function of this server; '' leaves it to the generator. */
  protected setProduct(i: number, functionId: string, product: string): void {
    this.edit((d) => {
      const { [functionId]: _, ...others } = d.devices[i].products ?? {};
      d.devices[i].products = product ? { ...others, [functionId]: product } : others;
    });
  }

  /** The functions of a server with several products to choose from, in the order of the catalogue. */
  protected withChoice(g: DeviceGroup): CatalogFunction[] {
    return this.functions().filter((f) => g.functions?.includes(f.id) && f.products.length > 1);
  }

  /** The ones with a single product, which the page only names. */
  protected withoutChoice(g: DeviceGroup): CatalogFunction[] {
    return this.functions().filter((f) => g.functions?.includes(f.id) && f.products.length === 1);
  }

  protected setServiceName(i: number, name: string): void {
    this.edit((d) => (d.services[i].name = name));
  }

  protected setZone(i: number, zone: Zone): void {
    this.edit((d) => (d.services[i].exposure = zone));
  }

  protected addServer(): void {
    const template = this.serverTemplate;
    if (template) {
      this.edit((d) =>
        d.devices.splice(this.servers(), 0, {
          ...structuredClone(template),
          label: `Servidor ${this.servers() + 1}`,
          count: 1,
          functions: [],
          products: {},
        }),
      );
    }
  }

  protected removeDevice(i: number): void {
    this.edit((d) => d.devices.splice(i, 1));
  }

  protected addService(): void {
    this.edit((d) => d.services.push(emptyService()));
  }

  protected removeService(i: number): void {
    this.edit((d) => d.services.splice(i, 1));
  }

  /** The names of these functions, for the closed list (the options also show their MAGERIT type). */
  protected functionNames(ids: string[] | undefined): string {
    const names = new Map(this.functions().map((f) => [f.id, f.name]));
    return (ids ?? []).map((id) => names.get(id) ?? id).join(', ');
  }

  /** The same for what a service uses: the roles first, then the functions. */
  protected usesNames(s: ServiceSpec): string {
    const roles = new Map(this.roles().map((r) => [r.role, r.label]));
    return [...(s.roles ?? []).map((r) => 'Todos los ' + (roles.get(r) ?? r)), this.functionNames(s.functions)]
      .filter((x) => x)
      .join(', ');
  }

  /** S2-5: the MAGERIT v3 asset type of a function, in full. */
  protected mageritTitle(f: CatalogFunction): string {
    return `MAGERIT v3, libro II: [${f.mageritType}] ${f.mageritName}`;
  }

  /** What a service uses, as the options of its list: 'f:' + a function, 'r:' + a role. */
  protected uses(s: ServiceSpec): string[] {
    return [...(s.roles ?? []).map((r) => 'r:' + r), ...(s.functions ?? []).map((f) => 'f:' + f)];
  }

  protected setUses(i: number, values: string[]): void {
    this.edit((d) => {
      d.services[i].functions = values.filter((v) => v.startsWith('f:')).map((v) => v.slice(2));
      d.services[i].roles = values.filter((v) => v.startsWith('r:')).map((v) => v.slice(2));
    });
  }

  protected setLevel(i: number, key: 'c' | 'i' | 'd', level: string): void {
    this.edit((d) => (d.services[i][key] = level));
  }

  protected save(): void {
    const draft = this.draft();
    if (!draft) {
      return;
    }
    const profile: OrganizationProfile = {
      ...draft,
      name: draft.name.trim(),
      devices: draft.devices.map((g) => ({ ...g, label: g.label.trim() })),
      services: draft.services.map((s) => ({ ...s, name: s.name.trim() })),
    };
    this.saving.set(true);
    this.saveError.set(null);
    this.api.save(profile).subscribe({
      next: () => {
        this.saving.set(false);
        // Saved: from now on it is the profile being changed
        this.router.navigate(['/perfiles', profile.code], { queryParams: { guardado: 1 }, replaceUrl: true });
        if (!this.isNew()) {
          this.original.set(profile);
          this.savedNow.set(true);
        }
      },
      error: (e) => {
        this.saving.set(false);
        this.saveError.set(message(e, 'guardar'));
      },
    });
  }
}

/** A service to fill in: its controls are set by the backend when it is saved (50 %). */
function emptyService(): ServiceSpec {
  return { name: '', exposure: 'LAN', c: 'M', i: 'M', d: 'M', functions: [], roles: [], controls: null };
}

/** "Gestoría Martínez" -> "gestoria-martinez", a code for a new profile. */
function slug(text: string): string {
  return text
    .normalize('NFD')
    .replace(/\p{M}/gu, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+/, '')
    .slice(0, 40)
    .replace(/-+$/, '');
}

/**
 * What stops the profile from being saved and what looks wrong, in words for the page: the same checks as the
 * backend's ProfileCheck, plus a name and a code no other profile has.
 */
function check(
  p: OrganizationProfile | null,
  original: OrganizationProfile | null,
  functions: CatalogFunction[],
  profiles: Profile[],
): { problems: string[]; warnings: string[] } {
  const problems: string[] = [];
  const warnings: string[] = [];
  if (!p) {
    return { problems, warnings };
  }
  const nameOf = new Map(functions.map((f) => [f.id, f.name]));
  const fn = (id: string) => `«${nameOf.get(id) ?? id}»`;
  const today = new Date().toISOString().slice(0, 10);

  if (!p.code) {
    problems.push('Falta el código: sale solo al escribir el nombre.');
  } else if (!CODE.test(p.code) || p.code === 'perfiles' || p.code === 'nuevo') {
    problems.push('El código solo puede llevar minúsculas sin tilde, cifras y guiones (hasta 40), y no ser «perfiles» ni «nuevo».');
  } else if (!original && profiles.some((o) => o.code === p.code)) {
    problems.push(`Ya hay un perfil con el código «${p.code}»: elige otro.`);
  }
  const name = p.name.trim();
  if (!name) {
    problems.push('Ponle un nombre al perfil.');
  } else {
    const other = profiles.find((o) => o.code !== original?.code && o.name.trim().toLowerCase() === name.toLowerCase());
    if (other) {
      problems.push(`El perfil «${other.code}» ya se llama «${other.name}».`);
    }
  }
  if (!p.referenceDate || p.referenceDate < FIRST_EPSS_DAY || p.referenceDate > today) {
    problems.push(`El día T tiene que estar entre el ${FIRST_EPSS_DAY} (primeras puntuaciones EPSS) y hoy.`);
  }
  if (p.seed === null || p.seed < 0) {
    problems.push('La semilla tiene que ser un número entero de 0 en adelante.');
  }

  const labels = new Set<string>();
  const onDevices = new Set<string>();
  for (const g of p.devices) {
    const label = g.label.trim();
    if (!label) {
      problems.push('Un grupo de equipos no tiene nombre.');
    } else if (labels.has(label)) {
      problems.push(`Hay dos grupos de equipos que se llaman «${label}».`);
    }
    labels.add(label);
    if (!(g.count >= 1 && g.count <= MAX_COUNT)) {
      problems.push(`«${label}» tiene que tener entre 1 y ${MAX_COUNT} equipos.`);
    }
    (g.functions ?? []).forEach((f) => onDevices.add(f));
    for (const [f, product] of Object.entries(g.products ?? {})) {
      if (!functions.find((o) => o.id === f)?.products.some((o) => o.key === product)) {
        problems.push(`«${label}» tiene en ${fn(f)} un producto que no está en el catálogo: elige otro.`);
      }
    }
  }
  const roles = new Set(p.devices.map((g) => g.role));

  if (!p.services.length) {
    problems.push('El perfil necesita al menos un servicio.');
  }
  const names = new Set<string>();
  const usedFunctions = new Set<string>();
  const usedRoles = new Set<string>();
  for (const s of p.services) {
    const service = s.name.trim();
    if (!service) {
      problems.push('Un servicio no tiene nombre.');
    } else if (names.has(service)) {
      problems.push(`Hay dos servicios que se llaman «${service}».`);
    }
    names.add(service);
    const sFunctions = s.functions ?? [];
    const sRoles = s.roles ?? [];
    if (!sFunctions.length && !sRoles.length) {
      problems.push(`«${service || 'Sin nombre'}» no usa nada: elige funciones o los puestos.`);
    }
    for (const f of sFunctions) {
      if (!onDevices.has(f)) {
        problems.push(`«${service || 'Sin nombre'}» usa ${fn(f)}, que no lleva ningún servidor.`);
      }
    }
    for (const r of sRoles) {
      if (!roles.has(r)) {
        problems.push(`«${service || 'Sin nombre'}» usa los equipos «${r}», que el perfil no tiene.`);
      }
    }
    sFunctions.forEach((f) => usedFunctions.add(f));
    sRoles.forEach((r) => usedRoles.add(r));
  }

  for (const g of p.devices) {
    const gFunctions = g.functions ?? [];
    const unused = gFunctions.filter((f) => !usedFunctions.has(f));
    if (!usedRoles.has(g.role) && unused.length === gFunctions.length) {
      warnings.push(`Ningún servicio usa «${g.label}»: sus equipos no entrarán en ningún servicio.`);
    } else {
      unused.forEach((f) => warnings.push(`«${g.label}» lleva ${fn(f)}, que no usa ningún servicio.`));
    }
  }
  return { problems, warnings };
}

/** What went wrong, in words for the page; the backend's own message (in English) goes as the technical detail. */
function message(e: unknown, doing: string): string {
  if (e instanceof HttpErrorResponse) {
    const detail = e.error?.message ?? e.message;
    switch (e.status) {
      case 0:
        return 'El backend no responde. ¿Está arrancado?';
      case 400:
        return String(detail).startsWith('The profile cannot be generated')
          ? 'No se puede generar un catálogo con este perfil en su día T: lo normal es que algún sistema o programa ' +
              `aún no tuviera una versión con soporte ese día. Prueba con un T más reciente (detalle: ${detail}).`
          : `El backend no acepta el perfil (detalle: ${detail}).`;
      case 404:
        return 'Ese perfil no existe en scenarios/perfiles/.';
      case 409:
        return 'Ese es un perfil de partida y no se cambia: cópialo.';
      default:
        return `No se pudo ${doing}: error ${e.status} del backend (detalle: ${detail}).`;
    }
  }
  return String(e);
}
