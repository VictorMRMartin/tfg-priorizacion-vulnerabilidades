package es.uclm.tfg.priorizacion.ranking;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;

import org.junit.jupiter.api.Test;

/** S1-14: S6 (solo EPSS) orders by the probability that the CVE is exploited in the next 30 days, and nothing else. */
class EpssOnlyStrategyTest {

	private final RankingExamples examples = new RankingExamples();
	private final EpssOnlyStrategy s6 = new EpssOnlyStrategy();

	/** D 0.50, C 0.40 and A 0.02: from the highest EPSS to the lowest, whatever their CVSS (A has 9.8). */
	@Test
	void s6OrdersByEpss() {
		List<RankedCve> ranking = Ranking.of(s6, List.of(examples.a(), examples.d(), examples.c()));

		assertThat(ranking).extracting(RankedCve::cveId)
				.containsExactly("CVE-2099-000D", "CVE-2099-000C", "CVE-2099-000A");
		assertThat(ranking).extracting(RankedCve::score).containsExactly(0.5, 0.4, 0.02);
		assertThat(s6.id()).isEqualTo("S6");
		assertThat(s6.name()).isEqualTo("solo EPSS");
	}

	/** RF-16: B and E have the same EPSS (0.10) and reach both services, so the older one, E (2024), goes first. */
	@Test
	void aTieIsBrokenAsInRf16() {
		List<RankedCve> ranking = Ranking.of(s6, List.of(examples.b(), examples.e()));

		assertThat(ranking).extracting(RankedCve::cveId).containsExactly("CVE-2099-000E", "CVE-2099-000B");
	}

	/**
	 * Decision 4: S6 does not need the CVSS. F, not analysed by NVD yet, is ordered by its EPSS (0.05), between C and
	 * A, and is not marked "sin datos" as it is in S1, S2 and S3.
	 */
	@Test
	void s6DoesNotNeedTheCvss() {
		List<RankedCve> ranking = Ranking.of(s6, List.of(examples.a(), examples.f(), examples.c()));

		assertThat(ranking).extracting(RankedCve::cveId)
				.containsExactly("CVE-2099-000C", "CVE-2099-000F", "CVE-2099-000A");
		assertThat(ranking.get(1).noData()).isFalse();
	}

	/** Decision 4: without EPSS the probability is 0, so E without EPSS goes behind A (0.02), still with a score. */
	@Test
	void withoutEpssTheProbabilityIs0() {
		Candidate eWithoutEpss = examples.candidate(examples.e().cve(), null, null, examples.ubuntu);

		List<RankedCve> ranking = Ranking.of(s6, List.of(eWithoutEpss, examples.a()));

		assertThat(ranking).extracting(RankedCve::cveId).containsExactly("CVE-2099-000A", "CVE-2099-000E");
		assertThat(ranking.get(1).score()).isZero();
	}

}
