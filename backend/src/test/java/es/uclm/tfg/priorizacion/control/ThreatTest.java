package es.uclm.tfg.priorizacion.control;

import static es.uclm.tfg.priorizacion.control.Threat.DELIBERATE_MODIFICATION;
import static es.uclm.tfg.priorizacion.control.Threat.DENIAL_OF_SERVICE;
import static es.uclm.tfg.priorizacion.control.Threat.DISCLOSURE;
import static es.uclm.tfg.priorizacion.control.Threat.UNAUTHORISED_ACCESS;
import static es.uclm.tfg.priorizacion.vulnerability.CvssImpact.HIGH;
import static es.uclm.tfg.priorizacion.vulnerability.CvssImpact.LOW;
import static es.uclm.tfg.priorizacion.vulnerability.CvssImpact.NONE;
import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;

import org.junit.jupiter.api.Test;

import es.uclm.tfg.priorizacion.vulnerability.AttackVector;
import es.uclm.tfg.priorizacion.vulnerability.Cve;
import es.uclm.tfg.priorizacion.vulnerability.CvssImpact;

/**
 * S1-8: the MAGERIT threats of a CVE, from its CVSS impacts (decision 2). Confidentiality is [A.19], integrity
 * [A.15] and availability [A.24]; [A.11] is a CVE that needs no account and reaches C or I.
 */
class ThreatTest {

	@Test
	void aCveThatNeedsNoAccountAndDamagesEverythingBringsTheFourThreats() {
		assertThat(Threat.of(cve(HIGH, HIGH, HIGH, NONE)))
				.containsExactlyInAnyOrder(UNAUTHORISED_ACCESS, DELIBERATE_MODIFICATION, DISCLOSURE, DENIAL_OF_SERVICE);
	}

	@Test
	void aCveThatNeedsAnAccountIsNotUnauthorisedAccess() {
		assertThat(Threat.of(cve(HIGH, HIGH, HIGH, LOW)))
				.containsExactlyInAnyOrder(DELIBERATE_MODIFICATION, DISCLOSURE, DENIAL_OF_SERVICE);
	}

	@Test
	void aCveThatOnlyDamagesAvailabilityIsOnlyDenialOfService() {
		assertThat(Threat.of(cve(NONE, NONE, HIGH, NONE))).containsExactly(DENIAL_OF_SERVICE);
	}

	@Test
	void aLowImpactAlsoCounts() {
		assertThat(Threat.of(cve(LOW, NONE, NONE, HIGH))).containsExactly(DISCLOSURE);
	}

	@Test
	void aCveWithoutImpactsBringsNoThreat() {
		assertThat(Threat.of(cve(NONE, NONE, NONE, NONE))).isEmpty();
		assertThat(Threat.of(new Cve("CVE-2099-0000", Instant.parse("2025-01-15T00:00:00Z")))).isEmpty();
	}

	private static Cve cve(CvssImpact confidentiality, CvssImpact integrity, CvssImpact availability,
			CvssImpact privilegesRequired) {
		Cve cve = new Cve("CVE-2099-0001", Instant.parse("2025-01-15T00:00:00Z"));
		cve.setCvssMetrics(confidentiality, integrity, availability, AttackVector.NETWORK, privilegesRequired);
		return cve;
	}

}
