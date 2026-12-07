package es.uclm.tfg.priorizacion.ranking;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;

import org.junit.jupiter.api.Test;

/** S1-9: the tie-breakers of RF-16, the same for every strategy. The examples use S1 (gravedad, CVSS). */
class RankingTest {

	private final RankingExamples examples = new RankingExamples();
	private final SeverityStrategy s1 = new SeverityStrategy();

	/**
	 * Decision 2: the CVE that reaches more services goes first. B (Ubuntu, under the web and the remote access)
	 * goes before A (Apache, only the web), both 9.8; E before D, both 7.5, for the same reason.
	 */
	@Test
	void onATieTheCveThatReachesMoreServicesGoesFirst() {
		List<RankedCve> ranking = Ranking.of(s1, List.of(examples.a(), examples.d(), examples.e(), examples.b()));

		assertThat(ranking).extracting(RankedCve::cveId)
				.containsExactly("CVE-2099-000B", "CVE-2099-000A", "CVE-2099-000E", "CVE-2099-000D");
	}

}
