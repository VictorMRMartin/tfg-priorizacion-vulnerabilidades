package es.uclm.tfg.priorizacion.web;

import java.math.BigDecimal;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;

/**
 * The dashboard of a catalogue (S2-2, RF-36), as GET /api/dashboard answers it: the indicators, the first CVEs of
 * each strategy and the first ones of all of them combined.
 *
 * @param scenario      the catalogue code
 * @param referenceDate day T
 * @param targetLevel   the MARISMA risk level the indicator compares with (RF-30), 1 to 10
 * @param indicators    the counts at the top
 * @param columns       S1 to S6, each with its first CVEs
 * @param combined      the first CVEs of the six orders combined
 */
public record DashboardView(String scenario, LocalDate referenceDate, int targetLevel, Indicators indicators,
		List<Column> columns, List<CombinedRow> combined) {

	/**
	 * @param cves                 how many CVEs of the catalogue are pending (published before T, not resolved)
	 * @param inKev                how many were in CISA KEV on day T
	 * @param aboveTarget          how many have an S3 (riesgo MARISMA) level above the target level
	 * @param shortestDeadline     the most urgent S5 (BOD 26-04) deadline any CVE gets, e.g. "3 días"; null if S5
	 *                             could give none
	 * @param withShortestDeadline how many CVEs get it
	 */
	public record Indicators(int cves, int inKev, int aboveTarget, String shortestDeadline, int withShortestDeadline) {
	}

	/**
	 * The first CVEs of one strategy, as GET /api/ranking gives them, without the ones it cannot score.
	 *
	 * @param strategy     S1 to S6
	 * @param strategyName e.g. "riesgo MARISMA"
	 * @param cves         at most 10
	 */
	public record Column(String strategy, String strategyName, List<RankingView.Row> cves) {
	}

	/**
	 * One CVE of the combined order.
	 *
	 * @param position   from 1
	 * @param cve        the CVE id
	 * @param score      the sum of 1 / (60 + position) over the strategies that score it
	 * @param inTop      in how many of the six top 10s it is
	 * @param positions  its position in each strategy, S1 to S6; a strategy that cannot score it is left out
	 * @param cvss       its CVSS base score
	 * @param epss       its last EPSS up to day T
	 * @param inKevSince the day it entered KEV, if it is there
	 * @param services   the services it reaches
	 */
	public record CombinedRow(int position, String cve, double score, int inTop, Map<String, Integer> positions,
			BigDecimal cvss, BigDecimal epss, LocalDate inKevSince, List<String> services) {
	}

}
