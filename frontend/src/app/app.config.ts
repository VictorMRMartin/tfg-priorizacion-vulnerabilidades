import { ApplicationConfig, provideBrowserGlobalErrorListeners } from '@angular/core';
import { provideHttpClient, withFetch } from '@angular/common/http';
import { provideRouter } from '@angular/router';

import { routes } from './app.routes';

export const appConfig: ApplicationConfig = {
  providers: [
    provideBrowserGlobalErrorListeners(),
    // HttpClient to call the backend's /api (forwarded to localhost:8081 by proxy.conf.json)
    provideHttpClient(withFetch()),
    // The panel (S1-10) and the sprint 0 page
    provideRouter(routes),
  ],
};
