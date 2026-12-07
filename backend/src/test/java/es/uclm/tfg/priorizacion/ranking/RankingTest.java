package es.uclm.tfg.priorizacion.ranking;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;

import org.junit.jupiter.api.Test;

import es.uclm.tfg.priorizacion.vulnerability.CvssImpact;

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

	/** Decision 3: with the same score and services, the older CVE goes first: it has been exposed for longer. */
	@Test
	void thenTheOlderCveGoesFirst() {
		Candidate newer = apacheCve("CVE-2099-1000", "2024-05-01");
		Candidate older = apacheCve("CVE-2099-2000", "2023-05-01");

		List<RankedCve> ranking = Ranking.of(s1, List.of(newer, older));

		assertThat(ranking).extracting(RankedCve::cveId).containsExactly("CVE-2099-2000", "CVE-2099-1000");
	}

	/** Decision 3: if they still tie, the CVE id decides, so the order is always the same. */
	@Test
	void finallyTheCveIdDecides() {
		Candidate second = apacheCve("CVE-2024-0002", "2024-05-01");
		Candidate first = apacheCve("CVE-2024-0001", "2024-05-01");

		List<RankedCve> ranking = Ranking.of(s1, List.of(second, first));

		assertThat(ranking).extracting(RankedCve::cveId).containsExactly("CVE-2024-0001", "CVE-2024-0002");
	}

	/** A 7.0 CVE in Apache, so it only reaches the web. */
	private Candidate apacheCve(String id, String published) {
		return examples.candidate(RankingExamples.cve(id, "7.0", CvssImpact.HIGH, CvssImpact.NONE, CvssImpact.NONE,
				published), "0.10", null, examples.apache);
	}

}
