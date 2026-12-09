package es.uclm.tfg.priorizacion.ranking;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;

import org.junit.jupiter.api.Test;

/** S1-9: S2 (CVSS × EPSS) orders by the severity times the probability of exploitation in the next 30 days. */
class SeverityByEpssStrategyTest {

	private final RankingExamples examples = new RankingExamples();
	private final SeverityByEpssStrategy s2 = new SeverityByEpssStrategy();

	/** D 7.5 x 0.50 = 3.75, C 8.1 x 0.40 = 3.24, B 0.98, E 0.75, A 9.8 x 0.02 = 0.196, and F without CVSS. */
	@Test
	void s2MultipliesCvssByEpss() {
		List<RankedCve> ranking = Ranking.of(s2, examples.all());

		assertThat(ranking).extracting(RankedCve::cveId).containsExactly("CVE-2099-000D", "CVE-2099-000C",
				"CVE-2099-000B", "CVE-2099-000E", "CVE-2099-000A", "CVE-2099-000F");
		assertThat(ranking).extracting(RankedCve::score).containsExactly(3.75, 3.24, 0.98, 0.75, 0.196, null);
		assertThat(s2.id()).isEqualTo("S2");
		assertThat(s2.name()).isEqualTo("CVSS × EPSS");
	}

	/** Decision 4: without EPSS the probability is 0, so E scores 0: behind A (0.196) and ahead of F (no CVSS). */
	@Test
	void withoutEpssTheProbabilityIs0() {
		Candidate eWithoutEpss = examples.candidate(examples.e().cve(), null, null, examples.ubuntu);

		List<RankedCve> ranking = Ranking.of(s2, List.of(examples.f(), eWithoutEpss, examples.a()));

		assertThat(ranking).extracting(RankedCve::cveId)
				.containsExactly("CVE-2099-000A", "CVE-2099-000E", "CVE-2099-000F");
		assertThat(ranking.get(1).score()).isZero();
	}

}
