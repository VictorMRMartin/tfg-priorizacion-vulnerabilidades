import { Injectable, inject } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable } from 'rxjs';

import { ComponentType } from '../shared/catalog-api';

/** GET /api/profiles (backend web/ProfileView) */
export interface Profile {
  code: string;
  name: string;
  summary: string;
  referenceDate: string;
  seed: number | null;
  devices: number;
  groups: { label: string; role: string; count: number }[];
  /** The profile it was copied from in the page «Perfiles»; null = one of the profiles written by hand. */
  basedOn: string | null;
  /** How many services it has. */
  services: number;
}

/** What to generate; null = the profile's (backend web/GenerationRequest). */
export interface GenerationRequest {
  seed: number | null;
  referenceDate: string | null;
  /** The code to save the catalogue under; null = the one the generator gives it. */
  code: string | null;
}

/** POST /api/profiles/{p}/preview (backend web/CatalogPreviewView) */
export interface CatalogPreview {
  profile: string;
  code: string;
  name: string;
  referenceDate: string;
  seed: number;
  exists: boolean;
  components: number;
  devices: PreviewDevice[];
  services: PreviewService[];
}

export interface PreviewDevice {
  code: string;
  label: string;
  layers: PreviewLayer[];
}

export interface PreviewLayer {
  code: string;
  name: string;
  type: ComponentType;
  cpe: string;
  version: string | null;
  versionSource: string | null;
  runsOn: string | null;
}

export interface PreviewService {
  code: string;
  name: string;
  exposure: string;
  confidentiality: string;
  integrity: string;
  availability: string;
  components: number;
}

export type LoadStep = 'GENERATE' | 'NVD' | 'EPSS' | 'KEV' | 'SAVE';

/** POST /api/profiles/{p}/load and GET /api/loads/{id} (backend evaluation/CatalogLoads.Status) */
export interface LoadStatus {
  id: number;
  profile: string;
  seed: number | null;
  referenceDate: string | null;
  state: 'RUNNING' | 'DONE' | 'FAILED';
  step: LoadStep | null;
  done: number;
  total: number;
  scenario: string | null;
  components: number | null;
  cves: number | null;
  findings: number | null;
  error: string | null;
  started: string;
  finished: string | null;
}

/** The calls of the page «Generar catálogo» (S2-1) to the backend. */
@Injectable({ providedIn: 'root' })
export class GenerationApi {
  private readonly http = inject(HttpClient);

  profiles(): Observable<Profile[]> {
    return this.http.get<Profile[]>('/api/profiles');
  }

  preview(profile: string, request: GenerationRequest): Observable<CatalogPreview> {
    return this.http.post<CatalogPreview>(`/api/profiles/${profile}/preview`, request);
  }

  load(profile: string, request: GenerationRequest): Observable<LoadStatus> {
    return this.http.post<LoadStatus>(`/api/profiles/${profile}/load`, request);
  }

  loads(): Observable<LoadStatus[]> {
    return this.http.get<LoadStatus[]>('/api/loads');
  }

  status(id: number): Observable<LoadStatus> {
    return this.http.get<LoadStatus>(`/api/loads/${id}`);
  }
}
