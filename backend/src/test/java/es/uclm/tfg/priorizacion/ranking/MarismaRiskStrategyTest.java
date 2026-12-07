package es.uclm.tfg.priorizacion.ranking;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.within;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import es.uclm.tfg.priorizacion.control.ControlExamples;
import es.uclm.tfg.priorizacion.control.ServiceControls;
import es.uclm.tfg.priorizacion.control.VulnerabilityManagementMode;
import es.uclm.tfg.priorizacion.risk.MarismaRiskEngine;
import es.uclm.tfg.priorizacion.risk.RiskParameters;

/**
 * S1-9: S3 (riesgo MARISMA) orders by the risk of S1-8. The web (S01) has its example controls (8.8 calculated,
 * 8.22 at 50 %, WAF at 100 %); the remote access (S02) has none. The numbers are in
 * notas/s1-9-s1-14-preparacion-tdd.md.
 */
class MarismaRiskStrategyTest {

	private final RankingExamples examples = new RankingExamples();
	private final MarismaRiskEngine engine = new MarismaRiskEngine(RiskParameters.defaults(RankingExamples.T));
	private final Map<String, ServiceControls> controls = Map.of(
			"S01", new ServiceControls(ControlExamples.WEB, 100, VulnerabilityManagementMode.CALCULATED),
			"S02", new ServiceControls(Map.of(), 100, VulnerabilityManagementMode.CALCULATED));

	/**
	 * Decision 5: the residual risk of the CVE, the highest of its risk in each service it reaches. C (in KEV) 400,
	 * E 40 and B 40 (E is older), D 0 and A 0 (D is older: the WAF covers both in Apache), and F without CVSS.
	 */
	@Test
	void s3OrdersByTheResidualRisk() {
		MarismaRiskStrategy s3 = new MarismaRiskStrategy(engine, controls);

		List<RankedCve> ranking = Ranking.of(s3, examples.all());

		assertThat(ranking).extracting(RankedCve::cveId).containsExactly("CVE-2099-000C", "CVE-2099-000E",
				"CVE-2099-000B", "CVE-2099-000D", "CVE-2099-000A", "CVE-2099-000F");
		assertThat(ranking.get(0).score()).isCloseTo(400.2, within(1e-9));
		assertThat(ranking.get(4).score()).isCloseTo(1, within(1e-9));
		assertThat(ranking.get(5).noData()).isTrue();
		assertThat(s3.id()).isEqualTo("S3");
		assertThat(s3.name()).isEqualTo("riesgo MARISMA");
	}

	/** B gets 20 in the web (8.22 halves it) and 40 in the remote access: its risk is the 40 of S02 (D6). */
	@Test
	void theRiskOfACveIsTheHighestAmongTheServicesItReaches() {
		MarismaRiskStrategy s3 = new MarismaRiskStrategy(engine, controls);

		assertThat(s3.score(examples.b()).getAsDouble()).isCloseTo(40.92, within(1e-9));
	}

	/**
	 * The panel option: the pure risk, without the controls. D (200) goes up from fourth to second, which is what
	 * the WAF of the web gives: C 400, D 200, E 40, B 40, A 8, F.
	 */
	@Test
	void withThePureRiskTheControlsDoNotCount() {
		MarismaRiskStrategy pure = new MarismaRiskStrategy(engine, controls, MarismaRiskStrategy.View.PURE);

		List<RankedCve> ranking = Ranking.of(pure, examples.all());

		assertThat(ranking).extracting(RankedCve::cveId).containsExactly("CVE-2099-000C", "CVE-2099-000D",
				"CVE-2099-000E", "CVE-2099-000B", "CVE-2099-000A", "CVE-2099-000F");
		assertThat(ranking.get(1).score()).isCloseTo(200.6, within(1e-9));
	}

}
