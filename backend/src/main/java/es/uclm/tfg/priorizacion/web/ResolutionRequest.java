package es.uclm.tfg.priorizacion.web;

import jakarta.validation.constraints.NotNull;

/** Body of PUT /api/scenarios/{scenario}/cves/{cve}/resolution: true = resolved, false = open it again (S3-2). */
public record ResolutionRequest(@NotNull Boolean resolved) {
}
