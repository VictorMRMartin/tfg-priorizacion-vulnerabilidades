package es.uclm.tfg.priorizacion.web;

import java.math.BigDecimal;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.List;

import es.uclm.tfg.priorizacion.ranking.Candidate;
import es.uclm.tfg.priorizacion.scenario.BusinessService;
import es.uclm.tfg.priorizacion.vulnerability.EpssScore;

/**
 * A CVE of a catalogue as the Vulnerabilidades page lists it (S1-18), with what was known of it on day T: the same
 * CVEs, EPSS and KEV dates the strategies use (S1-9).
 *
 * @param cvssSource who gave the CVSS score: nvd@nist.gov, the CNA or CISA-ADP
 * @param epss the last EPSS loaded up to T; null if it has none
 * @param epssDate the day of that EPSS
 * @param inKevSince the day it entered KEV; null if it is not there
 * @param kevAtT whether it was already in KEV on day T
 * @param components how many components it was found in
 * @param services the codes of the services it reaches
 */
public record CveRowView(
		String cve,
		LocalDate published,
		BigDecimal cvss,
		String cvssVersion,
		String cvssSource,
		BigDecimal epss,
		BigDecimal percentile,
		LocalDate epssDate,
		LocalDate inKevSince,
		boolean kevAtT,
		int components,
		List<String> services) {

	/** @param epss the EPSS of the candidate's CVE (the same one its exploitation holds), or null */
	static CveRowView of(Candidate candidate, EpssScore epss, LocalDate referenceDate) {
		LocalDate kev = candidate.exploitation().inKevSince();
		return new CveRowView(candidate.cve().getId(),
				LocalDate.ofInstant(candidate.cve().getPublished(), ZoneOffset.UTC),
				candidate.cve().getCvssScore(), candidate.cve().getCvssVersion(), candidate.cve().getCvssSource(),
				candidate.exploitation().epss(), epss == null ? null : epss.getPercentile(),
				epss == null ? null : epss.getId().scoreDate(), kev, kev != null && !kev.isAfter(referenceDate),
				candidate.components().size(), candidate.services().stream().map(BusinessService::getCode).toList());
	}

}
