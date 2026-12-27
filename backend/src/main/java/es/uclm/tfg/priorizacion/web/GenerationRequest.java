package es.uclm.tfg.priorizacion.web;

import java.time.LocalDate;

/**
 * What the page «Generar catálogo» sends (S2-1). Each field can be missing, and then it is the profile's.
 * @param code the code to save the catalogue under; missing = the one the generator gives it (pequena-s7)
 */
public record GenerationRequest(Long seed, LocalDate referenceDate, String code) {

	static final GenerationRequest PROFILE_DEFAULTS = new GenerationRequest(null, null, null);

}
