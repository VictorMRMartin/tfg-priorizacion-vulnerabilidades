package es.uclm.tfg.priorizacion.web;

import java.time.LocalDate;

import es.uclm.tfg.priorizacion.scenario.Criticality;
import es.uclm.tfg.priorizacion.scenario.Exposure;

/**
 * A component as the sprint 0 page shows it (there it was an "asset"): the product (vendor, product, version), the
 * services its CVEs reach (businessFunction, joined with "; "), their most exposed position and highest criticality.
 */
public record AssetView(
		String scenario,
		LocalDate referenceDate,
		String code,
		String businessFunction,
		String vendor,
		String product,
		String version,
		String cpe,
		Exposure exposure,
		Criticality criticality,
		long cves) {
}
