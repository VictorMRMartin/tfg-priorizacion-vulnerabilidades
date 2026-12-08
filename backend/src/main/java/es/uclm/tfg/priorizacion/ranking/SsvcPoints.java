package es.uclm.tfg.priorizacion.ranking;

import java.time.LocalDate;
import java.util.Optional;

import es.uclm.tfg.priorizacion.vulnerability.AttackVector;
import es.uclm.tfg.priorizacion.vulnerability.Cve;
import es.uclm.tfg.priorizacion.vulnerability.CvssImpact;
import es.uclm.tfg.priorizacion.vulnerability.SsvcExploitation;
import es.uclm.tfg.priorizacion.vulnerability.SsvcTechnicalImpact;

/**
 * The three points CISA gives a CVE in NVD, on day T: what S4 (SSVC) and S5 (BOD 26-04) decide with. A point NVD lacks
 * is approximated from KEV and the CVSS.
 *
 * @param exploitation none, proof of concept or active; active if the CVE was in KEV on day T
 * @param automatable whether an attacker can automate the exploitation
 * @param technicalImpact partial or total control of the affected component
 * @param approximated true if NVD lacked any of the three and it was approximated
 */
record SsvcPoints(SsvcExploitation exploitation, boolean automatable, SsvcTechnicalImpact technicalImpact,
		boolean approximated) {

	/** Empty if a point is missing and the CVE has no CVSS to approximate it from. */
	static Optional<SsvcPoints> of(Candidate candidate, LocalDate referenceDate) {
		Cve cve = candidate.cve();
		Boolean automatable = cve.getSsvcAutomatable() != null ? cve.getSsvcAutomatable() : automatableFromCvss(cve);
		SsvcTechnicalImpact technicalImpact = cve.getSsvcTechnicalImpact() != null ? cve.getSsvcTechnicalImpact()
				: technicalImpactFromCvss(cve);
		if (automatable == null || technicalImpact == null) {
			return Optional.empty();
		}
		boolean approximated = cve.getSsvcExploitation() == null || cve.getSsvcAutomatable() == null
				|| cve.getSsvcTechnicalImpact() == null;
		return Optional.of(new SsvcPoints(exploitation(candidate, referenceDate), automatable, technicalImpact,
				approximated));
	}

	/**
	 * CISA's point is as of the import; a CVE that was in KEV on day T is actively exploited, whatever it says. Without
	 * CISA's point and out of KEV, none.
	 */
	private static SsvcExploitation exploitation(Candidate candidate, LocalDate referenceDate) {
		LocalDate inKevSince = candidate.exploitation().inKevSince();
		if (inKevSince != null && !inKevSince.isAfter(referenceDate)) {
			return SsvcExploitation.ACTIVE;
		}
		SsvcExploitation cisa = candidate.cve().getSsvcExploitation();
		return cisa != null ? cisa : SsvcExploitation.NONE;
	}

	/** Without CISA's point: automatable if it is attacked from the network without an account; null without CVSS. */
	private static Boolean automatableFromCvss(Cve cve) {
		if (cve.getAttackVector() == null || cve.getPrivilegesRequired() == null) {
			return null;
		}
		return cve.getAttackVector() == AttackVector.NETWORK && cve.getPrivilegesRequired() == CvssImpact.NONE;
	}

	/**
	 * Without CISA's point: total if the attacker gets both confidentiality and integrity (high), partial if not; null
	 * without CVSS.
	 */
	private static SsvcTechnicalImpact technicalImpactFromCvss(Cve cve) {
		if (cve.getConfidentialityImpact() == null || cve.getIntegrityImpact() == null) {
			return null;
		}
		return cve.getConfidentialityImpact() == CvssImpact.HIGH && cve.getIntegrityImpact() == CvssImpact.HIGH
				? SsvcTechnicalImpact.TOTAL
				: SsvcTechnicalImpact.PARTIAL;
	}

}
