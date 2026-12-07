import { Routes } from '@angular/router';

import { PanelPage } from './panel/panel-page';
import { SourcesPage } from './sources/sources-page';

export const routes: Routes = [
  { path: '', pathMatch: 'full', redirectTo: 'panel' },
  { path: 'panel', component: PanelPage, title: 'Panel · Priorización de vulnerabilidades' },
  { path: 'fuentes', component: SourcesPage, title: 'Fuentes · Priorización de vulnerabilidades' },
  { path: '**', redirectTo: 'panel' },
];
