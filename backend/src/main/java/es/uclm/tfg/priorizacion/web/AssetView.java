package es.uclm.tfg.priorizacion.web;

import java.time.LocalDate;

import es.uclm.tfg.priorizacion.scenario.Criticality;
import es.uclm.tfg.priorizacion.scenario.Exposure;

/** An asset as the frontend shows it: the business function and the product (vendor, product, version) it runs. */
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
