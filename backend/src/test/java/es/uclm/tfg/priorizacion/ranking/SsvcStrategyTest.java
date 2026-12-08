package es.uclm.tfg.priorizacion.ranking;

import static es.uclm.tfg.priorizacion.vulnerability.SsvcExploitation.ACTIVE;
import static es.uclm.tfg.priorizacion.vulnerability.SsvcExploitation.NONE;
import static es.uclm.tfg.priorizacion.vulnerability.SsvcExploitation.POC;
import static es.uclm.tfg.priorizacion.vulnerability.SsvcTechnicalImpact.PARTIAL;
import static es.uclm.tfg.priorizacion.vulnerability.SsvcTechnicalImpact.TOTAL;
import static org.assertj.core.api.Assertions.assertThat;

import java.time.LocalDate;
import java.util.List;

import org.junit.jupiter.api.Test;

import es.uclm.tfg.priorizacion.vulnerability.AttackVector;
import es.uclm.tfg.priorizacion.vulnerability.CvssImpact;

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

	/**
	 * CISA's points are as of the import, not as of day T. C entered KEV on 1 September 2025, before T, so its
	 * exploitation is active though CISA says "none": "Attend" instead of "Track", ahead of D ("Track*", EPSS 0.50). The
	 * same C entering KEV after T keeps CISA's "none" and goes behind D.
	 */
	@Test
	void inKevOnDayTTheExploitationIsActive() {
		Candidate c = examples.c();
		c.cve().setSsvc(NONE, false, PARTIAL);
		Candidate d = examples.d();
		d.cve().setSsvc(POC, false, PARTIAL);
		Candidate cInKevAfterT = examples.candidate(c.cve(), "0.40", LocalDate.of(2026, 6, 1), examples.openssh);

		assertThat(Ranking.of(s4, List.of(d, c))).extracting(RankedCve::cveId)
				.containsExactly("CVE-2099-000C", "CVE-2099-000D");
		assertThat(Ranking.of(s4, List.of(d, cInKevAfterT))).extracting(RankedCve::cveId)
				.containsExactly("CVE-2099-000D", "CVE-2099-000C");
	}

	/** The panel shows CISA's action next to each CVE; the strategies that give a number have no label. */
	@Test
	void theLabelIsCisasAction() {
		Candidate a = examples.a();
		a.cve().setSsvc(ACTIVE, true, TOTAL);
		Candidate d = examples.d();
		d.cve().setSsvc(POC, false, PARTIAL);

		assertThat(s4.label(a)).isEqualTo("Act");
		assertThat(s4.label(d)).isEqualTo("Track*");
		assertThat(new EpssOnlyStrategy().label(a)).isNull();
	}

	/**
	 * The example CVEs have no CISA points, so they are approximated. Exploitation: active if in KEV on day T, none
	 * otherwise. C (in KEV) is "Act" and A (not in KEV) "Attend"; both are reached from the network without an account
	 * and have high confidentiality and integrity.
	 */
	@Test
	void withoutCisasPointsTheExploitationComesFromKev() {
		assertThat(s4.label(examples.c())).isEqualTo("Act");
		assertThat(s4.label(examples.a())).isEqualTo("Attend");
	}

	/** Automatable if it is attacked from the network without an account: A needing an account is not, so "Track*". */
	@Test
	void withoutCisasPointsItIsAutomatableFromTheNetworkWithoutAnAccount() {
		Candidate a = examples.a();
		a.cve().setCvssMetrics(CvssImpact.HIGH, CvssImpact.HIGH, CvssImpact.HIGH, AttackVector.NETWORK, CvssImpact.LOW);

		assertThat(s4.label(a)).isEqualTo("Track*");
	}

	/**
	 * Total impact if confidentiality and integrity are both high. C attacked locally (not automatable) is "Act" with
	 * total impact and "Attend" when it only touches availability.
	 */
	@Test
	void withoutCisasPointsTheImpactIsTotalIfConfidentialityAndIntegrityAreHigh() {
		Candidate c = examples.c();
		c.cve().setCvssMetrics(CvssImpact.HIGH, CvssImpact.HIGH, CvssImpact.HIGH, AttackVector.LOCAL, CvssImpact.NONE);
		Candidate cOnlyAvailability = examples.c();
		cOnlyAvailability.cve().setCvssMetrics(CvssImpact.NONE, CvssImpact.NONE, CvssImpact.HIGH, AttackVector.LOCAL,
				CvssImpact.NONE);

		assertThat(s4.label(c)).isEqualTo("Act");
		assertThat(s4.label(cOnlyAvailability)).isEqualTo("Attend");
	}

	/**
	 * The panel marks a CVE when any of CISA's three points was approximated. The strategies that do not use them never
	 * approximate.
	 */
	@Test
	void theCvesWithApproximatedPointsAreMarked() {
		Candidate withPoints = examples.a();
		withPoints.cve().setSsvc(NONE, true, TOTAL);
		Candidate withoutTheImpact = examples.a();
		withoutTheImpact.cve().setSsvc(NONE, true, null);

		assertThat(s4.approximated(withPoints)).isFalse();
		assertThat(s4.approximated(withoutTheImpact)).isTrue();
		assertThat(s4.approximated(examples.a())).isTrue();
		assertThat(new EpssOnlyStrategy().approximated(examples.a())).isFalse();
	}

	/**
	 * F, not analysed by NVD yet, has neither CVSS nor CISA's points: there is nothing to approximate them from, so it
	 * goes last as "sin datos", as in S1, S2 and S3. With CISA's points it needs no CVSS.
	 */
	@Test
	void withoutCvssOrCisasPointsThereIsNoData() {
		Candidate fWithPoints = examples.f();
		fWithPoints.cve().setSsvc(POC, false, PARTIAL);

		List<RankedCve> ranking = Ranking.of(s4, List.of(examples.f(), examples.a()));

		assertThat(ranking).extracting(RankedCve::cveId).containsExactly("CVE-2099-000A", "CVE-2099-000F");
		assertThat(ranking.get(1).noData()).isTrue();
		assertThat(s4.label(examples.f())).isNull();
		assertThat(s4.label(fWithPoints)).isEqualTo("Track*");
	}

}
