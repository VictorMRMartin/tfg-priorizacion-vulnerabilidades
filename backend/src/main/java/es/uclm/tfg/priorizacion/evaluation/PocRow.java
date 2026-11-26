package es.uclm.tfg.priorizacion.evaluation;

import java.math.BigDecimal;
import java.time.LocalDate;

import es.uclm.tfg.priorizacion.scenario.Criticality;
import es.uclm.tfg.priorizacion.scenario.Exposure;

/**
 * One finding of the proof of concept (a CVE on an asset) with everything the sources say about it at T:
 * one row of the CSV. Missing values (no CVSS, no EPSS, not in KEV) are null.
 */
public record PocRow(
		String asset,
		String businessFunction,
		Exposure exposure,
		Criticality criticality,
		String cve,
		LocalDate published,
		BigDecimal cvss,
		String cvssVersion,
		String cvssSource,
		BigDecimal epss,
		BigDecimal percentile,
		LocalDate kevDateAdded,
		LocalDate referenceDate) {

	/** In the KEV catalog at T: CISA had already confirmed it was being exploited. */
	public boolean kevAtT() {
		return kevDateAdded != null && !kevDateAdded.isAfter(referenceDate);
	}

	/** Added to KEV after T: the ground truth the strategies are judged against. */
	public boolean kevAfterT() {
		return kevDateAdded != null && kevDateAdded.isAfter(referenceDate);
	}

}
