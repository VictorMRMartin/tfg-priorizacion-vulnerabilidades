package es.uclm.tfg.priorizacion.ranking;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import es.uclm.tfg.priorizacion.control.ControlExamples;
import es.uclm.tfg.priorizacion.control.ServiceControls;
import es.uclm.tfg.priorizacion.control.VulnerabilityManagementMode;
import es.uclm.tfg.priorizacion.risk.MarismaRiskEngine;
import es.uclm.tfg.priorizacion.risk.RiskParameters;

/**
 * S1-9, S1-11, S1-13 and S1-14, last acceptance criterion: each strategy with the example scenario, the columns of
 * the table of expected orders in notas/s1-9-s1-14-preparacion-tdd.md. B goes first in S1, D in S2 and S6, and C, the
 * only one in KEV, in S3, S4 and S5.
 */
class ExampleRankingTest {

	private final RankingExamples examples = new RankingExamples();

	@Test
	void s1PutsTheMostSevereFirst() {
		assertThat(order(new SeverityStrategy())).containsExactly("B", "A", "C", "E", "D", "F");
	}

	@Test
	void s2PutsTheMostLikelyToBeExploitedAmongTheSevereFirst() {
		assertThat(order(new SeverityByEpssStrategy())).containsExactly("D", "C", "B", "E", "A", "F");
	}

	@Test
	void s3PutsTheCveInKevFirst() {
		Map<String, ServiceControls> controls = Map.of(
				"S01", new ServiceControls(ControlExamples.WEB, 100, VulnerabilityManagementMode.CALCULATED));
		MarismaRiskEngine engine = new MarismaRiskEngine(RiskParameters.defaults(RankingExamples.T));

		assertThat(order(new MarismaRiskStrategy(engine, controls))).containsExactly("C", "E", "B", "D", "A", "F");
	}

	/**
	 * S1-11: without CISA's points they are approximated. C, in KEV, is "Act"; the rest are reached from the network
	 * without an account by a service valued high, so "Attend", ordered by EPSS (D, then E and B tied at 0.10, E older,
	 * then A). F, without CVSS, has no data.
	 */
	@Test
	void s4PutsTheCveInKevFirstAndOrdersTheRestByEpss() {
		assertThat(order(new SsvcStrategy(RankingExamples.T))).containsExactly("C", "D", "E", "B", "A", "F");
	}

	/**
	 * S1-13: every example CVE is exposed (both services are in the DMZ) and its CISA points are approximated. C, in
	 * KEV, has 3 days and forensic triage; B and A (total impact) 3 days; D and E (only availability) 14 days; each
	 * deadline ordered by EPSS. F, without CVSS, has no data.
	 */
	@Test
	void s5PutsTheCveInKevFirstAndThenByDeadline() {
		assertThat(order(new Bod2604Strategy(RankingExamples.T))).containsExactly("C", "B", "A", "D", "E", "F");
	}

	/** Like S2 without the severity: C goes ahead of E and B, and F, without CVSS, is ordered by its EPSS. */
	@Test
	void s6PutsTheMostLikelyToBeExploitedFirst() {
		assertThat(order(new EpssOnlyStrategy())).containsExactly("D", "C", "E", "B", "F", "A");
	}

	/** The last letter of each CVE id, in the order of the strategy. */
	private List<String> order(PrioritizationStrategy strategy) {
		return Ranking.of(strategy, examples.all()).stream().map(r -> r.cveId().substring(r.cveId().length() - 1))
				.toList();
	}

}
