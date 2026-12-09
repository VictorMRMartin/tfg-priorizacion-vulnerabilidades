package es.uclm.tfg.priorizacion.web;

import java.math.BigDecimal;
import java.time.Instant;
import java.time.LocalDate;
import java.util.List;

import es.uclm.tfg.priorizacion.ranking.Candidate;
import es.uclm.tfg.priorizacion.ranking.MarismaRiskStrategy;
import es.uclm.tfg.priorizacion.ranking.PrioritizationStrategy;
import es.uclm.tfg.priorizacion.ranking.RankedCve;
import es.uclm.tfg.priorizacion.risk.RiskLevel;
import es.uclm.tfg.priorizacion.scenario.BusinessService;

/**
 * The order of the CVEs of a scenario with one strategy (S1-9), as GET /api/ranking answers it.
 *
 * @param scenario the scenario code
 * @param strategy S1 to S6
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
	 * @param label only with S4 and S5: CISA's action ("Act") or the BOD 26-04 deadline ("14 días")
	 * @param approximated only with S4 and S5: NVD lacked CISA's points and they were approximated
	 * @param noData shown as "sin datos", at the end
	 * @param services the services it reaches
	 * @param cvss its CVSS base score
	 * @param epss its last EPSS up to day T
	 * @param inKevSince the day it entered KEV, if it is there
	 * @param published when NVD published it
	 */
	public record Row(int position, String cve, Double score, Integer level, String label, boolean approximated,
			boolean noData, List<String> services, BigDecimal cvss, BigDecimal epss, LocalDate inKevSince,
			Instant published) {

		static Row of(RankedCve ranked, Candidate candidate, PrioritizationStrategy strategy) {
			boolean marismaScale = strategy instanceof MarismaRiskStrategy;
			Integer level = marismaScale && ranked.score() != null ? RiskLevel.of(ranked.score()) : null;
			return new Row(ranked.position(), ranked.cveId(), ranked.score(), level, strategy.label(candidate),
					strategy.approximated(candidate), ranked.noData(),
					candidate.services().stream().map(BusinessService::getCode).toList(),
					candidate.cve().getCvssScore(), candidate.exploitation().epss(),
					candidate.exploitation().inKevSince(), candidate.cve().getPublished());
		}

	}

}
