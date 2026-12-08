import { ApplicationConfig, provideBrowserGlobalErrorListeners } from '@angular/core';
import { provideHttpClient, withFetch } from '@angular/common/http';
import { provideRouter } from '@angular/router';
import { MatPaginatorIntl } from '@angular/material/paginator';

import { routes } from './app.routes';
import { spanishPaginator } from './shared/spanish-paginator';

export const appConfig: ApplicationConfig = {
  providers: [
    provideBrowserGlobalErrorListeners(),
    // HttpClient to call the backend's /api (forwarded to localhost:8081 by proxy.conf.json)
    provideHttpClient(withFetch()),
    // The pages of the side menu (S1-18)
    provideRouter(routes),
    // Material's paginator in Spanish
    { provide: MatPaginatorIntl, useFactory: spanishPaginator },
  ],
};
