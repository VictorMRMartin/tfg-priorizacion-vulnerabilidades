import { Component, computed, inject, signal } from '@angular/core';
import { HttpErrorResponse } from '@angular/common/http';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { RouterLink } from '@angular/router';
import { MatButtonModule } from '@angular/material/button';
import { MatTableModule } from '@angular/material/table';

import { GenerationApi, Profile } from '../catalogs/generation-api';

/**
 * S2-4 Perfiles (RF-37): the profiles there are. A security manager starts a blank one or copies one; the three
 * written by hand are copied, never changed; a profile made here can be changed again and generated from «Generar
 * catálogo».
 */
@Component({
  selector: 'app-profiles-page',
  imports: [RouterLink, MatButtonModule, MatTableModule],
  template: `
    <p class="small"><a routerLink="/catalogos/generar">← Generar catálogo</a></p>
    <h2>Perfiles de organización</h2>
    <p class="hint">
      Un perfil describe una organización sin suponer su negocio: cuántos servidores tiene y qué funciones lleva cada
      uno, cuántos puestos de trabajo y qué servicios da, con su valoración (C, I y D de MAGERIT) y su zona. Los
      modelos, sistemas y versiones los sortea el generador. Empieza uno en blanco, o copia el que más se parezca a tu
      organización y ajústalo; los tres perfiles de partida no se cambian.
    </p>
    <p><a mat-flat-button routerLink="/perfiles/nuevo">Nuevo perfil en blanco</a></p>

    @if (error()) {
      <p class="error">{{ error() }}</p>
    }
    <div class="table-card">
      <table mat-table [dataSource]="profiles()">
        <ng-container matColumnDef="name">
          <th mat-header-cell *matHeaderCellDef>Perfil</th>
          <td mat-cell *matCellDef="let p" class="name">
            <b>{{ p.name }}</b><span class="muted small"> · {{ p.code }}</span>
            <div class="muted small">{{ p.summary }}</div>
          </td>
        </ng-container>
        <ng-container matColumnDef="size">
          <th mat-header-cell *matHeaderCellDef>Equipos y servicios</th>
          <td mat-cell *matCellDef="let p" class="nowrap">{{ p.devices }} equipos · {{ p.services }} servicios</td>
        </ng-container>
        <ng-container matColumnDef="origin">
          <th mat-header-cell *matHeaderCellDef>Origen</th>
          <td mat-cell *matCellDef="let p" class="nowrap">
            @if (p.basedOn) {
              Hecho aquí, a partir de «{{ nameOf(p.basedOn) }}»
            } @else {
              <span class="tag">De partida</span>
            }
          </td>
        </ng-container>
        <ng-container matColumnDef="actions">
          <th mat-header-cell *matHeaderCellDef></th>
          <td mat-cell *matCellDef="let p" class="actions">
            @if (p.basedOn) {
              <a mat-button [routerLink]="['/perfiles', p.code]">Editar</a>
            }
            <a mat-button routerLink="/perfiles/nuevo" [queryParams]="{ desde: p.code }">Copiar</a>
            <a mat-button routerLink="/catalogos/generar" [queryParams]="{ perfil: p.code }">Generar catálogo</a>
          </td>
        </ng-container>
        <tr mat-header-row *matHeaderRowDef="columns"></tr>
        <tr mat-row *matRowDef="let p; columns: columns"></tr>
      </table>
    </div>
  `,
  styles: `
    .name { min-width: 260px; }
    .actions { min-width: 130px; }
    .actions a { display: inline-block; }
  `,
})
export class ProfilesPage {
  private readonly api = inject(GenerationApi);

  protected readonly columns = ['name', 'size', 'origin', 'actions'];
  protected readonly profiles = signal<Profile[]>([]);
  protected readonly error = signal<string | null>(null);
  private readonly names = computed(() => new Map(this.profiles().map((p) => [p.code, p.name])));

  constructor() {
    this.api
      .profiles()
      .pipe(takeUntilDestroyed())
      .subscribe({
        next: (profiles) => this.profiles.set(profiles),
        error: (e: HttpErrorResponse) =>
          this.error.set(e.status === 0 ? 'El backend no responde. ¿Está arrancado?' : `Error ${e.status} del backend.`),
      });
  }

  protected nameOf(code: string): string {
    return this.names().get(code) ?? code;
  }
}
