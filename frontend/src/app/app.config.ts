import { ApplicationConfig, provideBrowserGlobalErrorListeners } from '@angular/core';
import { provideHttpClient, withFetch } from '@angular/common/http';

export const appConfig: ApplicationConfig = {
  providers: [
    provideBrowserGlobalErrorListeners(),
    // HttpClient to call the backend's /api (forwarded to localhost:8081 by proxy.conf.json)
    provideHttpClient(withFetch()),
  ],
};
