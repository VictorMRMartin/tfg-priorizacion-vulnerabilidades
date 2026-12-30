import { Injectable, inject } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable } from 'rxjs';

import { Profile } from '../catalogs/generation-api';

/**
 * A whole profile, as scenarios/perfiles/<code>.json has it (backend scenario/generator/OrganizationProfile). The
 * page changes only some fields; the rest (types, makers, systems, programs, patch delays) go back as they came.
 */
export interface OrganizationProfile {
  description?: string;
  code: string;
  name: string;
  basedOn?: string;
  sector?: string;
  referenceDate: string;
  seed: number | null;
  patchDelayMonths?: number;
  assetBase?: string;
  devices: DeviceGroup[];
  services: ServiceSpec[];
}

/** A group of alike devices; role 'servidor' for servers, 'puesto' for workstations. */
export interface DeviceGroup {
  role: string;
  label: string;
  count: number;
  /** The catalogue functions of a server. */
  functions?: string[];
  /** The product chosen for some of them (function -> product key); the generator draws the others (S3-1). */
  products?: Record<string, string>;
  [kept: string]: unknown;
}

export type Zone = 'DMZ' | 'LAN' | 'ISOLATED';

/** A service: what it uses (catalogue functions, or every device of a role), its zone and its MAGERIT valuation. */
export interface ServiceSpec {
  name: string;
  exposure: Zone;
  c: string;
  i: string;
  d: string;
  functions?: string[];
  roles?: string[];
  /** null for a new service: the backend gives it the default controls. */
  controls?: Record<string, number> | null;
}

/** GET /api/functions (backend web/ProfileQuery.FunctionView) */
export interface CatalogFunction {
  id: string;
  name: string;
  assetType: string;
  webApplication: boolean;
  /** Its MAGERIT v3 asset type, e.g. SW.std.dbms (S2-5) */
  mageritType: string;
  /** The name of that type in MAGERIT, e.g. "sistema de gestión de bases de datos" */
  mageritName: string;
  /** The products a server can have for it (S3-1) */
  products: { key: string; name: string }[];
}

/** The calls of the page «Perfiles» (S2-4) to the backend. */
@Injectable({ providedIn: 'root' })
export class ProfilesApi {
  private readonly http = inject(HttpClient);

  functions(): Observable<CatalogFunction[]> {
    return this.http.get<CatalogFunction[]>('/api/functions');
  }

  profile(code: string): Observable<OrganizationProfile> {
    return this.http.get<OrganizationProfile>(`/api/profiles/${code}`);
  }

  save(profile: OrganizationProfile): Observable<Profile> {
    return this.http.put<Profile>(`/api/profiles/${profile.code}`, profile);
  }
}
