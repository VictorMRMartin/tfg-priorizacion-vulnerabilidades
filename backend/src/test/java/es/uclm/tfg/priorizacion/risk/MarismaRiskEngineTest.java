package es.uclm.tfg.priorizacion.risk;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.within;

import java.math.BigDecimal;
import java.time.LocalDate;
import java.util.Map;

import org.junit.jupiter.api.Test;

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

	private Component component(String code) {
		return scenario.getComponents().stream().filter(c -> c.getCode().equals(code)).findFirst().orElseThrow();
	}

}
