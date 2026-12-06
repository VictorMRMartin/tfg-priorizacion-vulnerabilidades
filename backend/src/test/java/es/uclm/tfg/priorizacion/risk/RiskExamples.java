package es.uclm.tfg.priorizacion.risk;

import java.time.Instant;

import es.uclm.tfg.priorizacion.vulnerability.AttackVector;
import es.uclm.tfg.priorizacion.vulnerability.Cve;
import es.uclm.tfg.priorizacion.vulnerability.CvssImpact;

/** CVEs built in code for the risk tests, with only the CVSS data the risk uses. */
final class RiskExamples {

	private RiskExamples() {
	}

	/** A CVE with these impacts on C, I and A, exploited from the network without an account. */
	static Cve cve(String id, CvssImpact confidentiality, CvssImpact integrity, CvssImpact availability) {
		return cve(id, confidentiality, integrity, availability, CvssImpact.NONE);
	}

	/** The same, with the privileges the attacker needs. */
	static Cve cve(String id, CvssImpact confidentiality, CvssImpact integrity, CvssImpact availability,
			CvssImpact privilegesRequired) {
		Cve cve = new Cve(id, Instant.parse("2025-01-15T00:00:00Z"));
		cve.setCvssMetrics(confidentiality, integrity, availability, AttackVector.NETWORK, privilegesRequired);
		return cve;
	}

}
