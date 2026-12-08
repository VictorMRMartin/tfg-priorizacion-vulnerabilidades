package es.uclm.tfg.priorizacion.ranking;

import static es.uclm.tfg.priorizacion.vulnerability.SsvcExploitation.ACTIVE;
import static es.uclm.tfg.priorizacion.vulnerability.SsvcExploitation.NONE;
import static es.uclm.tfg.priorizacion.vulnerability.SsvcTechnicalImpact.PARTIAL;
import static es.uclm.tfg.priorizacion.vulnerability.SsvcTechnicalImpact.TOTAL;
import static org.assertj.core.api.Assertions.assertThat;

import java.time.LocalDate;
import java.util.List;

import org.junit.jupiter.api.Test;

import es.uclm.tfg.priorizacion.scenario.BusinessService;
import es.uclm.tfg.priorizacion.scenario.Exposure;

/**
 * S1-13: S5 (BOD 26-04) orders by the deadline of table 1 and, within each deadline, by EPSS. Both example services
 * are in the DMZ, so every example CVE is publicly exposed.
 */
class Bod2604StrategyTest {

	private final RankingExamples examples = new RankingExamples();
	private final Bod2604Strategy s5 = new Bod2604Strategy(RankingExamples.T);

	/**
	 * Exposed and out of KEV: A, automatable with total impact, has 3 days; D, automatable with partial impact, 14. A
	 * goes first though its EPSS (0.02) is lower than D's (0.50).
	 */
	@Test
	void s5OrdersByDeadline() {
		Candidate a = examples.a();
		a.cve().setSsvc(NONE, true, TOTAL);
		Candidate d = examples.d();
		d.cve().setSsvc(NONE, true, PARTIAL);

		List<RankedCve> ranking = Ranking.of(s5, List.of(d, a));

		assertThat(ranking).extracting(RankedCve::cveId).containsExactly("CVE-2099-000A", "CVE-2099-000D");
		assertThat(s5.id()).isEqualTo("S5");
		assertThat(s5.name()).isEqualTo("BOD 26-04");
	}

	/** Within the same deadline, by EPSS: A (0.02) and B (0.10) both have 3 days, so B goes first. */
	@Test
	void withinTheSameDeadlineTheHigherEpssGoesFirst() {
		Candidate a = examples.a();
		a.cve().setSsvc(NONE, true, TOTAL);
		Candidate b = examples.b();
		b.cve().setSsvc(NONE, true, TOTAL);

		List<RankedCve> ranking = Ranking.of(s5, List.of(a, b));

		assertThat(ranking).extracting(RankedCve::cveId).containsExactly("CVE-2099-000B", "CVE-2099-000A");
	}

	/** The panel shows the deadline next to each CVE, as the directive words it. */
	@Test
	void theLabelIsTheDeadline() {
		Candidate a = examples.a();
		a.cve().setSsvc(NONE, true, TOTAL);
		Candidate c = examples.c();
		c.cve().setSsvc(ACTIVE, true, TOTAL);
		Candidate d = examples.d();
		d.cve().setSsvc(NONE, false, PARTIAL);

		assertThat(s5.label(a)).isEqualTo("3 días");
		assertThat(s5.label(c)).isEqualTo("3 días y triaje forense");
		assertThat(s5.label(d)).isEqualTo("60 días");
	}

	/**
	 * Publicly exposed means reaching a service in the DMZ. A only reaches the web service: in the DMZ, automatable
	 * with total impact, it has 3 days; with the service moved to the LAN, 60 days, and not automatable, the next
	 * upgrade.
	 */
	@Test
	void itIsExposedIfItReachesAServiceInTheDmz() {
		Candidate a = examples.a();
		a.cve().setSsvc(NONE, true, TOTAL);
		Candidate aNotAutomatable = examples.a();
		aNotAutomatable.cve().setSsvc(NONE, false, TOTAL);
		BusinessService web = examples.scenario.getServices().stream().filter(s -> s.getCode().equals("S01"))
				.findFirst().orElseThrow();

		assertThat(s5.label(a)).isEqualTo("3 días");

		web.revalue(web.getConfidentiality(), web.getIntegrity(), web.getAvailability(), Exposure.LAN);

		assertThat(s5.label(a)).isEqualTo("60 días");
		assertThat(s5.label(aNotAutomatable)).isEqualTo("En la próxima actualización");
	}

	/**
	 * In KEV means in KEV on day T. C entered on 1 September 2025: exposed, not automatable and with partial impact, it
	 * has 14 days; the same C entering KEV after T, 60.
	 */
	@Test
	void inKevMeansInKevOnDayT() {
		Candidate c = examples.c();
		c.cve().setSsvc(NONE, false, PARTIAL);
		Candidate cInKevAfterT = examples.candidate(c.cve(), "0.40", LocalDate.of(2026, 6, 1), examples.openssh);

		assertThat(s5.label(c)).isEqualTo("14 días");
		assertThat(s5.label(cInKevAfterT)).isEqualTo("60 días");
	}

	/**
	 * Without CISA's points, the same approximation as S4 (SSVC), and the panel marks it. C has none: reached from the
	 * network without an account (automatable) and with high confidentiality and integrity (total), exposed and in KEV,
	 * it has 3 days and forensic triage.
	 */
	@Test
	void withoutCisasPointsItUsesTheApproximationOfS4AndMarksIt() {
		Candidate withPoints = examples.a();
		withPoints.cve().setSsvc(NONE, true, TOTAL);

		assertThat(s5.label(examples.c())).isEqualTo("3 días y triaje forense");
		assertThat(s5.approximated(examples.c())).isTrue();
		assertThat(s5.approximated(withPoints)).isFalse();
	}

	/** F has neither CVSS nor CISA's points: as in S4 (SSVC), it goes last as "sin datos". */
	@Test
	void withoutCvssOrCisasPointsThereIsNoData() {
		List<RankedCve> ranking = Ranking.of(s5, List.of(examples.f(), examples.a()));

		assertThat(ranking).extracting(RankedCve::cveId).containsExactly("CVE-2099-000A", "CVE-2099-000F");
		assertThat(ranking.get(1).noData()).isTrue();
		assertThat(s5.label(examples.f())).isNull();
	}

}
