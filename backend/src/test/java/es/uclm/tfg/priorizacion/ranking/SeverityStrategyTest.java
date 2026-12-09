package es.uclm.tfg.priorizacion.ranking;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;

import org.junit.jupiter.api.Test;

/** S1-9: S1 (gravedad, CVSS) orders the CVEs by their CVSS score, highest first. */
class SeverityStrategyTest {

	private final RankingExamples examples = new RankingExamples();
	private final SeverityStrategy s1 = new SeverityStrategy();

	@Test
	void s1OrdersByCvssFromHighestToLowest() {
		List<RankedCve> ranking = Ranking.of(s1, List.of(examples.d(), examples.a(), examples.c()));

		assertThat(ranking).extracting(RankedCve::cveId)
				.containsExactly("CVE-2099-000A", "CVE-2099-000C", "CVE-2099-000D");
		assertThat(ranking).extracting(RankedCve::score).containsExactly(9.8, 8.1, 7.5);
		assertThat(ranking).extracting(RankedCve::position).containsExactly(1, 2, 3);
	}

	@Test
	void s1IsIdentifiedByItsIdAndName() {
		assertThat(s1.id()).isEqualTo("S1");
		assertThat(s1.name()).isEqualTo("gravedad, CVSS");
	}

}
