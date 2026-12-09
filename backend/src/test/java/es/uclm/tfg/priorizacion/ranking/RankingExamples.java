package es.uclm.tfg.priorizacion.ranking;

import java.math.BigDecimal;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.List;

import es.uclm.tfg.priorizacion.risk.Exploitation;
import es.uclm.tfg.priorizacion.scenario.BusinessService;
import es.uclm.tfg.priorizacion.scenario.Component;
import es.uclm.tfg.priorizacion.scenario.Scenario;
import es.uclm.tfg.priorizacion.scenario.ScenarioExamples;
import es.uclm.tfg.priorizacion.vulnerability.AttackVector;
import es.uclm.tfg.priorizacion.vulnerability.Cve;
import es.uclm.tfg.priorizacion.vulnerability.CvssImpact;

/**
 * The seven invented CVEs of notas/s1-9-s1-14-preparacion-tdd.md on the example scenario (ScenarioExamples.layered),
 * with T = 1 May 2026. A new instance for every test, because some tests change the scenario.
 */
final class RankingExamples {

	static final LocalDate T = LocalDate.of(2026, 5, 1);

	final Scenario scenario = ScenarioExamples.layered();
	final Component firmware = component("C02");
	final Component ubuntu = component("C03");
	final Component apache = component("C04");
	final Component openssh = component("C05");

	/** Apache, 9.8, EPSS 0.02, published 1 July 2024. */
	Candidate a() {
		return candidate(cve("CVE-2099-000A", "9.8", CvssImpact.HIGH, CvssImpact.HIGH, CvssImpact.HIGH, "2024-07-01"),
				"0.02", null, apache);
	}

	/** Ubuntu (both services), 9.8, EPSS 0.10, published 15 January 2025. */
	Candidate b() {
		return candidate(cve("CVE-2099-000B", "9.8", CvssImpact.HIGH, CvssImpact.HIGH, CvssImpact.HIGH, "2025-01-15"),
				"0.10", null, ubuntu);
	}

	/** OpenSSH, 8.1, EPSS 0.40, in KEV since 1 September 2025, published 1 July 2024. */
	Candidate c() {
		return candidate(cve("CVE-2099-000C", "8.1", CvssImpact.HIGH, CvssImpact.HIGH, CvssImpact.HIGH, "2024-07-01"),
				"0.40", LocalDate.of(2025, 9, 1), openssh);
	}

	/** Apache, 7.5, only availability, EPSS 0.50, published 10 October 2023. */
	Candidate d() {
		return candidate(cve("CVE-2099-000D", "7.5", CvssImpact.NONE, CvssImpact.NONE, CvssImpact.HIGH, "2023-10-10"),
				"0.50", null, apache);
	}

	/** Ubuntu (both services), 7.5, only availability, EPSS 0.10, published 1 February 2024. */
	Candidate e() {
		return candidate(cve("CVE-2099-000E", "7.5", CvssImpact.NONE, CvssImpact.NONE, CvssImpact.HIGH, "2024-02-01"),
				"0.10", null, ubuntu);
	}

	/** The firmware (both services), not analysed by NVD yet: no CVSS. EPSS 0.05, published 1 March 2025. */
	Candidate f() {
		Cve cve = new Cve("CVE-2099-000F", LocalDate.of(2025, 3, 1).atStartOfDay().toInstant(ZoneOffset.UTC));
		return candidate(cve, "0.05", null, firmware);
	}

	/** Like A, but published on 1 June 2026, after T. EPSS 0.30. */
	Candidate g() {
		return candidate(cve("CVE-2099-000G", "9.8", CvssImpact.HIGH, CvssImpact.HIGH, CvssImpact.HIGH, "2026-06-01"),
				"0.30", null, apache);
	}

	/** A to F, the ones published before T, in no particular order. */
	List<Candidate> all() {
		return List.of(f(), c(), a(), e(), b(), d());
	}

	/** A CVE found in these components; it reaches every service that uses them, directly or as a lower layer. */
	Candidate candidate(Cve cve, String epss, LocalDate inKevSince, Component... components) {
		List<Component> found = Arrays.asList(components);
		List<BusinessService> services = scenario.getServices().stream()
				.filter(s -> s.allComponents().stream().anyMatch(found::contains))
				.toList();
		Exploitation exploitation = new Exploitation(epss == null ? null : new BigDecimal(epss), inKevSince);
		return new Candidate(cve, exploitation, found, services);
	}

	/** A CVE with this CVSS score and these impacts, from the network and without an account. */
	static Cve cve(String id, String score, CvssImpact confidentiality, CvssImpact integrity, CvssImpact availability,
			String published) {
		Cve cve = new Cve(id, LocalDate.parse(published).atStartOfDay().toInstant(ZoneOffset.UTC));
		cve.setCvss(new BigDecimal(score), "3.1", null, "nvd@nist.gov");
		cve.setCvssMetrics(confidentiality, integrity, availability, AttackVector.NETWORK, CvssImpact.NONE);
		return cve;
	}

	private Component component(String code) {
		return scenario.getComponents().stream().filter(c -> c.getCode().equals(code)).findFirst().orElseThrow();
	}

}
