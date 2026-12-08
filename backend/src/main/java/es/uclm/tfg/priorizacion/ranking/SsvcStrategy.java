package es.uclm.tfg.priorizacion.ranking;

import java.time.LocalDate;
import java.util.Optional;
import java.util.OptionalDouble;

import es.uclm.tfg.priorizacion.vulnerability.AttackVector;
import es.uclm.tfg.priorizacion.vulnerability.Cve;
import es.uclm.tfg.priorizacion.vulnerability.CvssImpact;
import es.uclm.tfg.priorizacion.vulnerability.SsvcExploitation;
import es.uclm.tfg.priorizacion.vulnerability.SsvcTechnicalImpact;

/**
 * S4 (SSVC): CISA's decision tree with the points CISA gives each CVE in NVD and the value of the services it reaches
 * (mission and well-being). The action decides the order; within each action, the EPSS.
 */
public class SsvcStrategy implements PrioritizationStrategy {

	private final LocalDate referenceDate;

	public SsvcStrategy(LocalDate referenceDate) {
		this.referenceDate = referenceDate;
	}

	@Override
	public String id() {
		return "S4";
	}

	@Override
	public String name() {
		return "SSVC";
	}

	/** The action's place (Track 0 to Act 3) times 10, plus the EPSS (0 to 1), so the EPSS only orders within it. */
	@Override
	public OptionalDouble score(Candidate candidate) {
		return decision(candidate)
				.map(d -> OptionalDouble.of(d.ordinal() * 10 + candidate.exploitation().epssOrZero().doubleValue()))
				.orElse(OptionalDouble.empty());
	}

	/** CISA's action: "Act", "Attend", "Track*" or "Track". */
	@Override
	public String label(Candidate candidate) {
		return decision(candidate).map(SsvcDecision::label).orElse(null);
	}

	/** True if NVD lacks any of CISA's three points for this CVE. */
	@Override
	public boolean approximated(Candidate candidate) {
		Cve cve = candidate.cve();
		return cve.getSsvcExploitation() == null || cve.getSsvcAutomatable() == null
				|| cve.getSsvcTechnicalImpact() == null;
	}

	private Optional<SsvcDecision> decision(Candidate candidate) {
		Cve cve = candidate.cve();
		Boolean automatable = cve.getSsvcAutomatable() != null ? cve.getSsvcAutomatable() : automatableFromCvss(cve);
		SsvcTechnicalImpact technicalImpact = cve.getSsvcTechnicalImpact() != null ? cve.getSsvcTechnicalImpact()
				: technicalImpactFromCvss(cve);
		if (automatable == null || technicalImpact == null) {
			return Optional.empty();
		}
		return Optional.of(SsvcTree.decide(exploitation(candidate), automatable, technicalImpact,
				MissionWellbeing.of(candidate.services())));
	}

	/**
	 * CISA's point is as of the import; a CVE that was in KEV on day T is actively exploited, whatever it says. Without
	 * CISA's point and out of KEV, none.
	 */
	private SsvcExploitation exploitation(Candidate candidate) {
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
