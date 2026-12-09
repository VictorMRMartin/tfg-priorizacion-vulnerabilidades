import { Component, computed, input } from '@angular/core';
import { DecimalPipe } from '@angular/common';

import { ComponentType } from './catalog-api';

/** The severity of a CVSS score as CVSS 3.1 and 4.0 name it, in Spanish, with its CSS class. */
export interface Severity {
  label: string;
  cls: 'critical' | 'high' | 'medium' | 'low' | 'none';
}

/** CVSS 3.1 specification, section 5: 9.0-10.0 critical, 7.0-8.9 high, 4.0-6.9 medium, 0.1-3.9 low, 0 none. */
export function severity(score: number | null | undefined): Severity | null {
  if (score == null) {
    return null;
  }
  if (score >= 9) {
    return { label: 'Crítica', cls: 'critical' };
  }
  if (score >= 7) {
    return { label: 'Alta', cls: 'high' };
  }
  if (score >= 4) {
    return { label: 'Media', cls: 'medium' };
  }
  if (score > 0) {
    return { label: 'Baja', cls: 'low' };
  }
  return { label: 'Ninguna', cls: 'none' };
}

/**
 * What a layer is: a device, a firmware, an operating system or a program. The CPE part "o" is used for systems and
 * firmware alike; a firmware runs right on the device, and NVD names most of them "..._firmware".
 */
export function layerLabel(type: ComponentType, cpe: string, belowType?: ComponentType | null): string {
  switch (type) {
    case 'HARDWARE':
      return 'Equipo';
    case 'APPLICATION':
      return 'Programa';
    default:
      return belowType === 'HARDWARE' || /_firmware:/.test(cpe) ? 'Firmware' : 'Sistema';
  }
}

/** A CVSS score with its severity, in colour and in words (S1-18: not by colour alone). */
@Component({
  selector: 'app-cvss',
  imports: [DecimalPipe],
  template: `
    @if (sev(); as s) {
      <span class="badge sev-{{ s.cls }}" [title]="'CVSS ' + (version() ?? '') + ', gravedad ' + s.label">
        {{ score() | number: '1.1-1' }} · {{ s.label }}
      </span>
    } @else {
      <span class="badge sev-unknown" title="La CVE no tiene puntuación CVSS 3.x ni 4.0">sin CVSS</span>
    }
  `,
})
export class CvssBadge {
  readonly score = input<number | null>(null);
  readonly version = input<string | null>(null);
  protected readonly sev = computed(() => severity(this.score()));
}

/** Whether the CVE is in CISA KEV, in colour and in words: already on day T, or only after it. */
@Component({
  selector: 'app-kev',
  template: `
    @if (since()) {
      @if (atT()) {
        <span class="badge kev-at" [title]="'En el catálogo KEV de CISA desde el ' + since()">KEV · {{ since() }}</span>
      } @else {
        <span class="badge kev-after" [title]="'Entró en KEV el ' + since() + ', después de T: no cuenta en el orden'">
          KEV después de T · {{ since() }}
        </span>
      }
    }
  `,
})
export class KevBadge {
  readonly since = input<string | null>(null);
  readonly atT = input(false);
}
