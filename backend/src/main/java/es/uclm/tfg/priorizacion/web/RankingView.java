package es.uclm.tfg.priorizacion.web;

import java.math.BigDecimal;
import java.time.Instant;
import java.time.LocalDate;
import java.util.List;

import es.uclm.tfg.priorizacion.ranking.Candidate;
import es.uclm.tfg.priorizacion.ranking.RankedCve;
import es.uclm.tfg.priorizacion.risk.RiskLevel;
import es.uclm.tfg.priorizacion.scenario.BusinessService;

/**
 * The order of the CVEs of a scenario with one strategy (S1-9), as GET /api/ranking answers it.
 *
 * @param scenario the scenario code
 * @param strategy S1, S2, S3 or S6
 * @param strategyName what it orders by, e.g. "riesgo MARISMA"
 * @param referenceDate the day T the order is worked out for
 * @param cves the CVEs, in order
 */
public record RankingView(String scenario, String strategy, String strategyName, LocalDate referenceDate,
		List<Row> cves) {

	/**
	 * One CVE of the order.
	 *
	 * @param position from 1
	 * @param cve the CVE id
	 * @param score what the strategy gave it; null without the data it needs
	 * @param level only with S3: the MARISMA risk level of the score, 1 to 10 (S1-10, target level)
	 * @param noData shown as "sin datos", at the end
	 * @param services the services it reaches
	 * @param cvss its CVSS base score
	 * @param epss its last EPSS up to day T
	 * @param inKevSince the day it entered KEV, if it is there
	 * @param published when NVD published it
	 */
	public record Row(int position, String cve, Double score, Integer level, boolean noData, List<String> services,
			BigDecimal cvss, BigDecimal epss, LocalDate inKevSince, Instant published) {

		/** @param marismaScale whether the score is a MARISMA risk (S3), so it has a level */
		static Row of(RankedCve ranked, Candidate candidate, boolean marismaScale) {
			Integer level = marismaScale && ranked.score() != null ? RiskLevel.of(ranked.score()) : null;
			return new Row(ranked.position(), ranked.cveId(), ranked.score(), level, ranked.noData(),
					candidate.services().stream().map(BusinessService::getCode).toList(),
					candidate.cve().getCvssScore(), candidate.exploitation().epss(),
					candidate.exploitation().inKevSince(), candidate.cve().getPublished());
		}

	}

}
