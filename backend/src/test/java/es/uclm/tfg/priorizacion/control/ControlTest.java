package es.uclm.tfg.priorizacion.control;

import static es.uclm.tfg.priorizacion.control.Control.NETWORK_SEGREGATION;
import static es.uclm.tfg.priorizacion.control.Control.SECURE_AUTHENTICATION;
import static es.uclm.tfg.priorizacion.control.Control.VULNERABILITY_MANAGEMENT;
import static es.uclm.tfg.priorizacion.control.Control.WEB_APPLICATION_FIREWALL;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;

import org.junit.jupiter.api.Test;

import es.uclm.tfg.priorizacion.scenario.Component;
import es.uclm.tfg.priorizacion.scenario.Scenario;
import es.uclm.tfg.priorizacion.scenario.ScenarioExamples;
import es.uclm.tfg.priorizacion.vulnerability.AttackVector;
import es.uclm.tfg.priorizacion.vulnerability.Cve;
import es.uclm.tfg.priorizacion.vulnerability.CvssImpact;

/** S1-7: the control x threat matrix of the MVP and the CVEs and components each control counts on. */
class ControlTest {

	private final Scenario scenario = ScenarioExamples.layered();
	private final Component ubuntu = scenario.getComponents().get(2);
	private final Component apache = scenario.getComponents().get(3);
	private final Component openssh = scenario.getComponents().get(4);

	@Test
	void networkSegregationOnlySlowsUnauthorisedAccessAndTheOthersEveryThreat() {
		assertThat(Threat.values()).filteredOn(NETWORK_SEGREGATION::slows)
				.containsExactly(Threat.UNAUTHORISED_ACCESS);
		assertThat(Threat.values()).allMatch(VULNERABILITY_MANAGEMENT::slows)
				.allMatch(SECURE_AUTHENTICATION::slows)
				.allMatch(WEB_APPLICATION_FIREWALL::slows);
	}

	@Test
	void networkSegregationCountsOnCvesExploitedFromTheNetwork() {
		assertThat(NETWORK_SEGREGATION.countsOn(cve(AttackVector.NETWORK, null), apache)).isTrue();
		assertThat(NETWORK_SEGREGATION.countsOn(cve(AttackVector.ADJACENT, null), apache)).isTrue();
		assertThat(NETWORK_SEGREGATION.countsOn(cve(AttackVector.LOCAL, null), apache)).isFalse();
		assertThat(NETWORK_SEGREGATION.countsOn(cve(AttackVector.PHYSICAL, null), apache)).isFalse();
		assertThat(NETWORK_SEGREGATION.countsOn(cve(null, null), apache)).isFalse();
	}

	@Test
	void secureAuthenticationCountsOnCvesThatNeedAnAccount() {
		assertThat(SECURE_AUTHENTICATION.countsOn(cve(AttackVector.NETWORK, CvssImpact.LOW), openssh)).isTrue();
		assertThat(SECURE_AUTHENTICATION.countsOn(cve(AttackVector.NETWORK, CvssImpact.HIGH), openssh)).isTrue();
		assertThat(SECURE_AUTHENTICATION.countsOn(cve(AttackVector.NETWORK, CvssImpact.NONE), openssh)).isFalse();
		assertThat(SECURE_AUTHENTICATION.countsOn(cve(AttackVector.NETWORK, null), openssh)).isFalse();
	}

	/** Acceptance criterion: the WAF only counts in web applications. */
	@Test
	void theWafOnlyCountsOnWebApplications() {
		Cve anyCve = cve(AttackVector.NETWORK, CvssImpact.NONE);

		assertThat(WEB_APPLICATION_FIREWALL.countsOn(anyCve, apache)).isTrue();
		assertThat(WEB_APPLICATION_FIREWALL.countsOn(anyCve, openssh)).isFalse();
		assertThat(WEB_APPLICATION_FIREWALL.countsOn(anyCve, ubuntu)).isFalse();
	}

	@Test
	void vulnerabilityManagementCountsOnEveryCve() {
		assertThat(VULNERABILITY_MANAGEMENT.countsOn(cve(null, null), ubuntu)).isTrue();
	}

	@Test
	void theMatrixAndTheConditionMustBothHold() {
		Cve fromTheNetwork = cve(AttackVector.NETWORK, CvssImpact.NONE);
		Cve local = cve(AttackVector.LOCAL, CvssImpact.NONE);

		assertThat(NETWORK_SEGREGATION.slows(Threat.UNAUTHORISED_ACCESS, fromTheNetwork, apache)).isTrue();
		assertThat(NETWORK_SEGREGATION.slows(Threat.DISCLOSURE, fromTheNetwork, apache)).isFalse();
		assertThat(NETWORK_SEGREGATION.slows(Threat.UNAUTHORISED_ACCESS, local, apache)).isFalse();
	}

	@Test
	void onlyAProgramCanBeAWebApplication() {
		assertThatThrownBy(ubuntu::markAsWebApplication)
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("C03");
	}

	private static Cve cve(AttackVector attackVector, CvssImpact privilegesRequired) {
		Cve cve = new Cve("CVE-2099-0001", Instant.parse("2024-01-01T00:00:00Z"));
		cve.setCvssMetrics(CvssImpact.HIGH, CvssImpact.HIGH, CvssImpact.HIGH, attackVector, privilegesRequired);
		return cve;
	}

}
