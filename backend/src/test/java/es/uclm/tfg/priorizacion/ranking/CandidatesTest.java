package es.uclm.tfg.priorizacion.ranking;

import static org.assertj.core.api.Assertions.assertThat;

import java.math.BigDecimal;
import java.time.LocalDate;
import java.util.List;

import org.junit.jupiter.api.Test;

import es.uclm.tfg.priorizacion.scenario.BusinessService;
import es.uclm.tfg.priorizacion.vulnerability.Cve;
import es.uclm.tfg.priorizacion.vulnerability.EpssScore;
import es.uclm.tfg.priorizacion.vulnerability.Finding;
import es.uclm.tfg.priorizacion.vulnerability.KevEntry;

/** S1-9: from the findings of a scenario to the CVEs to rank, as they stood on day T (RF-15, decisions 1 and 6). */
class CandidatesTest {

	private static final LocalDate T = RankingExamples.T;

	private final RankingExamples examples = new RankingExamples();
	private final Cve b = examples.b().cve();
	private final Cve c = examples.c().cve();
	private final Cve e = examples.e().cve();
	private final Cve g = examples.g().cve();

	private final List<Finding> findings = List.of(
			new Finding(examples.ubuntu, b),
			new Finding(examples.firmware, b),
			new Finding(examples.openssh, c),
			new Finding(examples.ubuntu, e),
			new Finding(examples.apache, g));

	/** Decision 6: G was published on 1 June 2026, after T, so nobody could rank it then. */
	@Test
	void onlyTheCvesPublishedBeforeTAreRanked() {
		List<Candidate> candidates = Candidates.of(examples.scenario.getServices(), findings, List.of(), List.of(), T);

		assertThat(candidates).extracting(candidate -> candidate.cve().getId())
				.containsExactly("CVE-2099-000B", "CVE-2099-000C", "CVE-2099-000E");
	}

	/** Decision 1: each CVE once, with every component it was found in and every service it reaches. */
	@Test
	void eachCveOnceWithItsComponentsAndServices() {
		Candidate candidateB = Candidates.of(examples.scenario.getServices(), findings, List.of(), List.of(), T)
				.getFirst();

		assertThat(candidateB.components()).containsExactly(examples.ubuntu, examples.firmware);
		assertThat(candidateB.services()).extracting(BusinessService::getCode).containsExactly("S01", "S02");
	}

	/** RF-15: the EPSS of day T, not a later one; and the date the CVE entered KEV, from the KEV catalogue. */
	@Test
	void theExploitationIsTheOneKnownOnDayT() {
		List<EpssScore> epss = List.of(
				new EpssScore("CVE-2099-000E", T, new BigDecimal("0.10"), new BigDecimal("0.9"), "v2025.03.14"),
				new EpssScore("CVE-2099-000E", T.plusMonths(1), new BigDecimal("0.90"), new BigDecimal("0.99"),
						"v2025.03.14"));
		List<KevEntry> kev = List.of(new KevEntry("CVE-2099-000C", LocalDate.of(2025, 9, 1), "OpenBSD", "OpenSSH",
				"Invented", LocalDate.of(2025, 9, 22), "Unknown"));

		List<Candidate> candidates = Candidates.of(examples.scenario.getServices(), findings, epss, kev, T);

		assertThat(candidates.get(2).exploitation().epss()).isEqualByComparingTo("0.10");
		assertThat(candidates.get(1).exploitation().inKevSince()).isEqualTo(LocalDate.of(2025, 9, 1));
		assertThat(candidates.get(0).exploitation().epss()).isNull();
	}

	/** RF-15: with no EPSS loaded for day T, the last one loaded before it counts; a later one never does. */
	@Test
	void withoutTheEpssOfDayTTheLastOneBeforeItCounts() {
		List<EpssScore> epss = List.of(
				new EpssScore("CVE-2099-000E", T.minusDays(3), new BigDecimal("0.20"), new BigDecimal("0.9"),
						"v2025.03.14"),
				new EpssScore("CVE-2099-000E", T.minusDays(10), new BigDecimal("0.05"), new BigDecimal("0.8"),
						"v2025.03.14"),
				new EpssScore("CVE-2099-000E", T.plusDays(1), new BigDecimal("0.90"), new BigDecimal("0.99"),
						"v2025.03.14"));

		List<Candidate> candidates = Candidates.of(examples.scenario.getServices(), findings, epss, List.of(), T);

		assertThat(candidates.get(2).exploitation().epss()).isEqualByComparingTo("0.20");
	}

}
