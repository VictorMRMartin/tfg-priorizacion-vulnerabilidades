package es.uclm.tfg.priorizacion.risk;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.within;

import java.math.BigDecimal;
import java.time.Instant;
import java.time.LocalDate;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import es.uclm.tfg.priorizacion.control.Control;
import es.uclm.tfg.priorizacion.control.ControlExamples;
import es.uclm.tfg.priorizacion.control.ServiceControls;
import es.uclm.tfg.priorizacion.control.VulnerabilityManagementMode;
import es.uclm.tfg.priorizacion.scenario.BusinessService;
import es.uclm.tfg.priorizacion.scenario.Component;
import es.uclm.tfg.priorizacion.scenario.Exposure;
import es.uclm.tfg.priorizacion.scenario.MageritLevel;
import es.uclm.tfg.priorizacion.scenario.Scenario;
import es.uclm.tfg.priorizacion.scenario.ScenarioExamples;
import es.uclm.tfg.priorizacion.vulnerability.Cve;
import es.uclm.tfg.priorizacion.vulnerability.CvssImpact;

/**
 * S1-8: the risk of S3 (MARISMA risk) of a CVE in a business service. The example scenario: the corporate web (S01,
 * C = M, I = A, D = A, in the DMZ) runs on Apache -> Ubuntu -> firmware -> server. The numbers are worked out by
 * hand in notas/s1-8-preparacion-tdd.md.
 */
class MarismaRiskEngineTest {

	private static final LocalDate T = LocalDate.of(2026, 5, 1);
	private static final Exploitation EPSS_10 = new Exploitation(new BigDecimal("0.10"), null);

	/** B: high impact on C, I and A, from the network, without an account. */
	private static final Cve B = RiskExamples.cve("CVE-2099-000B", CvssImpact.HIGH, CvssImpact.HIGH, CvssImpact.HIGH);

	/** E: only availability, high. */
	private static final Cve E = RiskExamples.cve("CVE-2099-000E", CvssImpact.NONE, CvssImpact.NONE, CvssImpact.HIGH);

	private final Scenario scenario = ScenarioExamples.layered();
	private final BusinessService web = scenario.getServices().getFirst();
	private final Component ubuntu = component("C03");
	private final MarismaRiskEngine engine = new MarismaRiskEngine(RiskParameters.defaults(T));

	/** Without any control the residual risk is the pure one. */
	private final ServiceControls noControls = new ServiceControls(Map.of(), 100,
			VulnerabilityManagementMode.CALCULATED);

	/** Impact = max(3, 4, 4) = 4, so 100 x 4 x 0.10 x 1 = 40, rescaled 40.92: level 6. */
	@Test
	void thePureRiskIsValueTimesDegradationTimesProbabilityTimesExposure() {
		RiskResult result = engine.risk(new CveInComponent(B, ubuntu, EPSS_10), web, noControls).orElseThrow();

		assertThat(result.pure().raw()).isCloseTo(40, within(1e-9));
		assertThat(result.pure().rescaled()).isCloseTo(40.92, within(1e-9));
		assertThat(result.pure().level()).isEqualTo(6);
	}

	/** D4: in the LAN the exposure factor is 0.5, so 20, rescaled 20.96: level 5. */
	@Test
	void aServiceInTheLanIsHalfAsExposed() {
		web.revalue(MageritLevel.MEDIUM, MageritLevel.HIGH, MageritLevel.HIGH, Exposure.LAN);

		RiskResult result = engine.risk(new CveInComponent(B, ubuntu, EPSS_10), web, noControls).orElseThrow();

		assertThat(result.pure().raw()).isCloseTo(20, within(1e-9));
		assertThat(result.pure().level()).isEqualTo(5);
	}

	/** D3: in KEV before T the probability is 1, so 400, rescaled 400.2: level 10. */
	@Test
	void aCveInKevHasTheHighestProbability() {
		Exploitation inKev = new Exploitation(new BigDecimal("0.10"), LocalDate.of(2025, 9, 1));

		RiskResult result = engine.risk(new CveInComponent(B, ubuntu, inKev), web, noControls).orElseThrow();

		assertThat(result.pure().raw()).isCloseTo(400, within(1e-9));
		assertThat(result.pure().rescaled()).isCloseTo(400.2, within(1e-9));
		assertThat(result.pure().level()).isEqualTo(10);
	}

	/**
	 * D5 with the controls of the corporate web (8.8 at 60 %, 8.22 at 50 %, WAF at 100 %) and 8.8 calculated: only
	 * 8.22 counts, because B is [A.11] and comes from the network; 8.5 does not (B needs no account) and neither does
	 * the WAF (Ubuntu is not a web application). Vul = 1 x (1 - 0.5) = 0.5, so 20: level 5 instead of 6.
	 */
	@Test
	void theResidualRiskIsWhatTheControlsThatCountLeave() {
		ServiceControls controls = new ServiceControls(ControlExamples.WEB, 100, VulnerabilityManagementMode.CALCULATED);

		RiskResult result = engine.risk(new CveInComponent(B, ubuntu, EPSS_10), web, controls).orElseThrow();

		assertThat(result.pure().level()).isEqualTo(6);
		assertThat(result.residual().raw()).isCloseTo(20, within(1e-9));
		assertThat(result.residual().rescaled()).isCloseTo(20.96, within(1e-9));
		assertThat(result.residual().level()).isEqualTo(5);
	}

	/** Declared, 8.8 lowers the risk too: Vul = (1 - 0.6) x (1 - 0.5) = 0.2, so 8, rescaled 8.984: level 4. */
	@Test
	void declared88LowersTheResidualRisk() {
		ServiceControls controls = new ServiceControls(ControlExamples.WEB, 100, VulnerabilityManagementMode.DECLARED);

		RiskResult result = engine.risk(new CveInComponent(B, ubuntu, EPSS_10), web, controls).orElseThrow();

		assertThat(result.residual().raw()).isCloseTo(8, within(1e-9));
		assertThat(result.residual().level()).isEqualTo(4);
	}

	/**
	 * If B needs an account it is no longer [A.11]: 8.22 stops counting and 8.5, at 50 %, starts. Vul = 0.5, so 20:
	 * level 5.
	 */
	@Test
	void aCveThatNeedsAnAccountIsSlowedBySecureAuthenticationInsteadOfSegregation() {
		Cve withAccount = RiskExamples.cve("CVE-2099-000B", CvssImpact.HIGH, CvssImpact.HIGH, CvssImpact.HIGH,
				CvssImpact.LOW);
		Map<Control, Integer> declared = new HashMap<>(ControlExamples.WEB);
		declared.put(Control.SECURE_AUTHENTICATION, 50);
		ServiceControls controls = new ServiceControls(declared, 100, VulnerabilityManagementMode.CALCULATED);

		RiskResult result = engine.risk(new CveInComponent(withAccount, ubuntu, EPSS_10), web, controls).orElseThrow();

		assertThat(result.residual().raw()).isCloseTo(20, within(1e-9));
		assertThat(result.residual().level()).isEqualTo(5);
	}

	/**
	 * D: only availability, high, in Apache, EPSS 0.50. Pure: 4 x 0.5 x 1 = 200, level 9. Apache is a web
	 * application, so the WAF counts: at 80 %, Vul = 0.2, so 40: level 6.
	 */
	@Test
	void theWafOnlyCountsOnAWebApplication() {
		Cve d = RiskExamples.cve("CVE-2099-000D", CvssImpact.NONE, CvssImpact.NONE, CvssImpact.HIGH);
		Map<Control, Integer> declared = new HashMap<>(ControlExamples.WEB);
		declared.put(Control.WEB_APPLICATION_FIREWALL, 80);
		ServiceControls controls = new ServiceControls(declared, 100, VulnerabilityManagementMode.CALCULATED);
		Exploitation epss50 = new Exploitation(new BigDecimal("0.50"), null);

		RiskResult result = engine.risk(new CveInComponent(d, component("C04"), epss50), web, controls).orElseThrow();

		assertThat(result.pure().raw()).isCloseTo(200, within(1e-9));
		assertThat(result.pure().level()).isEqualTo(9);
		assertThat(result.residual().raw()).isCloseTo(40, within(1e-9));
		assertThat(result.residual().level()).isEqualTo(6);
	}

	/**
	 * E: only availability, high, in Ubuntu, EPSS 0.10. Ubuntu is under both services, and each one values
	 * availability differently: the corporate web (D = A) 100 x 4 x 0.10 = 40, the remote access (D = M) 30.
	 */
	@Test
	void theSameCveHasADifferentRiskInEachServiceItReaches() {
		BusinessService remoteAccess = scenario.getServices().get(1);

		RiskResult inWeb = engine.risk(new CveInComponent(E, ubuntu, EPSS_10), web, noControls).orElseThrow();
		RiskResult inRemoteAccess = engine.risk(new CveInComponent(E, ubuntu, EPSS_10), remoteAccess, noControls)
				.orElseThrow();

		assertThat(inWeb.pure().rescaled()).isCloseTo(40.92, within(1e-9));
		assertThat(inRemoteAccess.pure().raw()).isCloseTo(30, within(1e-9));
		assertThat(inRemoteAccess.pure().rescaled()).isCloseTo(30.94, within(1e-9));
	}

	/**
	 * D6: the risk of a service is the highest of its CVEs, in every layer. In the corporate web, B (Ubuntu) gives 40
	 * pure and 20 residual, D (Apache, EPSS 0.50) 200 and 0 (the WAF covers 100 %), and E (Ubuntu) 40 and 40. So the
	 * pure risk of the service is D's 200 and the residual E's 40. A CVE of OpenSSH, which the web does not use,
	 * does not count, even in KEV.
	 */
	@Test
	void theRiskOfAServiceIsTheHighestOfItsCves() {
		Cve d = RiskExamples.cve("CVE-2099-000D", CvssImpact.NONE, CvssImpact.NONE, CvssImpact.HIGH);
		Cve c = RiskExamples.cve("CVE-2099-000C", CvssImpact.HIGH, CvssImpact.HIGH, CvssImpact.HIGH);
		List<CveInComponent> found = List.of(
				new CveInComponent(B, ubuntu, EPSS_10),
				new CveInComponent(d, component("C04"), new Exploitation(new BigDecimal("0.50"), null)),
				new CveInComponent(E, ubuntu, EPSS_10),
				new CveInComponent(c, component("C05"), new Exploitation(null, LocalDate.of(2025, 9, 1))));
		ServiceControls controls = new ServiceControls(ControlExamples.WEB, 100, VulnerabilityManagementMode.CALCULATED);

		ServiceRisk risk = engine.serviceRisk(web, controls, found);

		assertThat(risk.cves()).extracting(RiskResult::cveId)
				.containsExactly("CVE-2099-000B", "CVE-2099-000D", "CVE-2099-000E");
		assertThat(risk.pure().raw()).isCloseTo(200, within(1e-9));
		assertThat(risk.residual().raw()).isCloseTo(40, within(1e-9));
	}

	/**
	 * Decision 5: a CVE without CVSS impacts (NVD has not analysed it yet) has no S3 risk; it goes at the end of the
	 * order as "sin datos" (S1-9) and does not count for the risk of the service.
	 */
	@Test
	void aCveWithoutCvssImpactsHasNoRisk() {
		Cve notAnalysed = new Cve("CVE-2099-000F", Instant.parse("2025-03-01T00:00:00Z"));
		CveInComponent found = new CveInComponent(notAnalysed, ubuntu, EPSS_10);

		assertThat(engine.risk(found, web, noControls)).isEmpty();
		assertThat(engine.serviceRisk(web, noControls, List.of(found, new CveInComponent(B, ubuntu, EPSS_10))).cves())
				.extracting(RiskResult::cveId).containsExactly("CVE-2099-000B");
	}

	private Component component(String code) {
		return scenario.getComponents().stream().filter(c -> c.getCode().equals(code)).findFirst().orElseThrow();
	}

}
