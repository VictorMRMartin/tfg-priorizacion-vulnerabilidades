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
 * S1-9, last acceptance criterion: each strategy with the example scenario, the columns of the table of expected
 * orders in notas/s1-9-s1-14-preparacion-tdd.md. Each one puts a different CVE first: B in S1, D in S2 and C, the
 * only one in KEV, in S3.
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

	/** The last letter of each CVE id, in the order of the strategy. */
	private List<String> order(PrioritizationStrategy strategy) {
		return Ranking.of(strategy, examples.all()).stream().map(r -> r.cveId().substring(r.cveId().length() - 1))
				.toList();
	}

}
