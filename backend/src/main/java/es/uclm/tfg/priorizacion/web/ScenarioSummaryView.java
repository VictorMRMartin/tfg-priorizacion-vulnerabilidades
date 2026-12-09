package es.uclm.tfg.priorizacion.web;

import java.time.LocalDate;

/**
 * A catalogue loaded in the database, as the Catálogos page lists it (S1-18): its day T and how much it holds.
 *
 * @param cves the different CVEs found in its components
 * @param findings the pairs component-CVE: a CVE of Windows in 300 workstations counts 300 times
 */
public record ScenarioSummaryView(
		String code,
		String name,
		String sector,
		LocalDate referenceDate,
		Long seed,
		long services,
		long components,
		long cves,
		long findings) {
}
