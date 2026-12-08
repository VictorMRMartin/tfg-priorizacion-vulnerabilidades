package es.uclm.tfg.priorizacion.ranking;

import static es.uclm.tfg.priorizacion.vulnerability.SsvcExploitation.ACTIVE;
import static es.uclm.tfg.priorizacion.vulnerability.SsvcExploitation.POC;
import static es.uclm.tfg.priorizacion.vulnerability.SsvcTechnicalImpact.TOTAL;
import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;

import org.junit.jupiter.api.Test;

/**
 * S1-11: S4 (SSVC) orders by CISA's action (Act, Attend, Track*, Track) and, within each action, by EPSS. Every
 * example CVE reaches a service valued high (A or MA), so mission and well-being is high for all of them.
 */
class SsvcStrategyTest {

	private final RankingExamples examples = new RankingExamples();
	private final SsvcStrategy s4 = new SsvcStrategy(RankingExamples.T);

	/**
	 * With CISA's points from NVD: A, actively exploited, automatable and with total impact, is "Act"; D, with a proof
	 * of concept, automatable and total, is "Attend". A goes first though its EPSS (0.02) is lower than D's (0.50).
	 */
	@Test
	void s4OrdersByCisasAction() {
		Candidate a = examples.a();
		a.cve().setSsvc(ACTIVE, true, TOTAL);
		Candidate d = examples.d();
		d.cve().setSsvc(POC, true, TOTAL);

		List<RankedCve> ranking = Ranking.of(s4, List.of(d, a));

		assertThat(ranking).extracting(RankedCve::cveId).containsExactly("CVE-2099-000A", "CVE-2099-000D");
		assertThat(s4.id()).isEqualTo("S4");
		assertThat(s4.name()).isEqualTo("SSVC");
	}

	/** Within the same action, by EPSS: B (0.10) and D (0.50) are both "Attend", so D goes first. */
	@Test
	void withinTheSameActionTheHigherEpssGoesFirst() {
		Candidate b = examples.b();
		b.cve().setSsvc(POC, true, TOTAL);
		Candidate d = examples.d();
		d.cve().setSsvc(POC, true, TOTAL);

		List<RankedCve> ranking = Ranking.of(s4, List.of(b, d));

		assertThat(ranking).extracting(RankedCve::cveId).containsExactly("CVE-2099-000D", "CVE-2099-000B");
	}

}
