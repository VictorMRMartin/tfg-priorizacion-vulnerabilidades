import { Routes } from '@angular/router';

const TITLE = ' · Priorización de vulnerabilidades';

/** The pages of the side menu (S1-18), each loaded when it is first opened. */
export const routes: Routes = [
  { path: '', pathMatch: 'full', redirectTo: 'catalogos' },
  {
    path: 'catalogos',
    loadComponent: () => import('./catalogs/catalogs-page').then((m) => m.CatalogsPage),
    title: 'Catálogos' + TITLE,
  },
  {
    path: 'catalogos/generar',
    loadComponent: () => import('./catalogs/generate-page').then((m) => m.GeneratePage),
    title: 'Generar catálogo' + TITLE,
  },
  {
    path: 'perfiles',
    loadComponent: () => import('./profiles/profiles-page').then((m) => m.ProfilesPage),
    title: 'Perfiles' + TITLE,
  },
  {
    path: 'perfiles/nuevo',
    loadComponent: () => import('./profiles/profile-editor-page').then((m) => m.ProfileEditorPage),
    title: 'Nuevo perfil' + TITLE,
  },
  {
    path: 'perfiles/:code',
    loadComponent: () => import('./profiles/profile-editor-page').then((m) => m.ProfileEditorPage),
    title: 'Editar perfil' + TITLE,
  },
  {
    path: 'cuadro-de-mandos',
    loadComponent: () => import('./dashboard/dashboard-page').then((m) => m.DashboardPage),
    title: 'Cuadro de mandos' + TITLE,
  },
  {
    path: 'activos',
    loadComponent: () => import('./assets/assets-page').then((m) => m.AssetsPage),
    title: 'Activos' + TITLE,
  },
  {
    path: 'vulnerabilidades',
    loadComponent: () => import('./vulnerabilities/vulnerabilities-page').then((m) => m.VulnerabilitiesPage),
    title: 'Vulnerabilidades' + TITLE,
  },
  {
    path: 'vulnerabilidades/:cve',
    loadComponent: () => import('./vulnerabilities/cve-detail-page').then((m) => m.CveDetailPage),
    title: 'Detalle de una CVE' + TITLE,
  },
  {
    path: 'panel',
    loadComponent: () => import('./panel/panel-page').then((m) => m.PanelPage),
    title: 'Panel' + TITLE,
  },
  // The sprint 0 page became Activos and Vulnerabilidades
  { path: 'fuentes', redirectTo: 'activos' },
  { path: '**', redirectTo: 'catalogos' },
];
