package es.uclm.tfg.priorizacion.control;

import static es.uclm.tfg.priorizacion.control.Control.NETWORK_SEGREGATION;
import static es.uclm.tfg.priorizacion.control.Control.SECURE_AUTHENTICATION;
import static es.uclm.tfg.priorizacion.control.Control.VULNERABILITY_MANAGEMENT;
import static es.uclm.tfg.priorizacion.control.Control.WEB_APPLICATION_FIREWALL;
import static es.uclm.tfg.priorizacion.control.VulnerabilityManagementMode.CALCULATED;
import static es.uclm.tfg.priorizacion.control.VulnerabilityManagementMode.DECLARED;
import static org.assertj.core.api.Assertions.assertThat;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import es.uclm.tfg.priorizacion.scenario.BusinessService;
import es.uclm.tfg.priorizacion.scenario.ScenarioExamples;
import es.uclm.tfg.priorizacion.vulnerability.Cve;

/**
 * S1-7: the coverage of each control on a service and the two modes of 8.8. The corporate web of the example runs on
 * Apache -> Ubuntu -> firmware -> server and declares 8.8 at 60 %, 8.22 at 50 % and a WAF at 100 %.
 */
class ServiceControlsTest {

	private final BusinessService web = ScenarioExamples.layered().getServices().getFirst();

	/** Acceptance criterion: 8.8 can be calculated from the open CVEs. */
	@Test
	void calculated88IsTheShareOfLayersWithNoOpenHighOrCriticalCve() {
		Map<String, List<Cve>> openCves = Map.of(
				"C03", List.of(cve("9.8")),   // Ubuntu: critical
				"C04", List.of(cve("5.3")),   // Apache: medium only
				"C05", List.of(cve("10.0"))); // OpenSSH: not under the web

		ServiceControls controls = ServiceControls.of(web, ControlExamples.WEB, openCves, CALCULATED);

		assertThat(controls.calculatedVulnerabilityManagement()).isEqualTo(75);
	}

	@Test
	void aScoreOf7CountsAsHigh() {
		ServiceControls controls = ServiceControls.of(web, ControlExamples.WEB, Map.of("C01", List.of(cve("7.0"))),
				CALCULATED);

		assertThat(controls.calculatedVulnerabilityManagement()).isEqualTo(75);
	}

	/**
	 * Acceptance criteria: calculated, 8.8 is shown but does not lower the risk; a control nobody has declared
	 * (here 8.5) is 0.
	 */
	@Test
	void inCalculatedMode88IsShownButDoesNotLowerTheRisk() {
		ServiceControls controls = ServiceControls.of(web, ControlExamples.WEB, Map.of(), CALCULATED);

		assertThat(controls.calculatedVulnerabilityManagement()).isEqualTo(100);
		assertThat(controls.declared(VULNERABILITY_MANAGEMENT)).isEqualTo(60);
		assertThat(controls.effective(VULNERABILITY_MANAGEMENT)).isZero();
		assertThat(controls.effective(NETWORK_SEGREGATION)).isEqualTo(50);
		assertThat(controls.effective(WEB_APPLICATION_FIREWALL)).isEqualTo(100);
		assertThat(controls.declared(SECURE_AUTHENTICATION)).isZero();
		assertThat(controls.effective(SECURE_AUTHENTICATION)).isZero();
	}

	/** Acceptance criterion: declared, 8.8 lowers the risk like the other controls. */
	@Test
	void inDeclaredMode88LowersTheRiskLikeTheOtherControls() {
		ServiceControls controls = ServiceControls.of(web, ControlExamples.WEB, Map.of("C03", List.of(cve("9.8"))),
				DECLARED);

		assertThat(controls.effective(VULNERABILITY_MANAGEMENT)).isEqualTo(60);
		assertThat(controls.calculatedVulnerabilityManagement()).isEqualTo(75);
	}

	private static Cve cve(String score) {
		Cve cve = new Cve("CVE-2099-" + score.replace(".", ""), Instant.parse("2024-01-01T00:00:00Z"));
		cve.setCvss(new BigDecimal(score), "3.1", null, "nvd@nist.gov");
		return cve;
	}

}
