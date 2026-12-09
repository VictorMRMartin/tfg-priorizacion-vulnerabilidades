package es.uclm.tfg.priorizacion.web;

import es.uclm.tfg.priorizacion.scenario.Exposure;
import es.uclm.tfg.priorizacion.scenario.MageritLevel;
import jakarta.validation.constraints.NotNull;

/** The new valuation of a service: C, I and D (VERY_LOW to VERY_HIGH, MB to MA in MAGERIT) and its exposure. */
public record ValuationRequest(
		@NotNull MageritLevel confidentiality,
		@NotNull MageritLevel integrity,
		@NotNull MageritLevel availability,
		@NotNull Exposure exposure) {
}
