package es.uclm.tfg.priorizacion.web;

import java.math.BigDecimal;
import java.time.LocalDate;

/** A CVE on an asset with what each source says about it at the scenario's T. Missing values are null. */
public record FindingView(
		String scenario,
		String asset,
		String cve,
		LocalDate published,
		BigDecimal cvss,
		String cvssSource,
		BigDecimal epss,
		BigDecimal percentile,
		LocalDate kevDateAdded,
		boolean kevAtT) {
}
