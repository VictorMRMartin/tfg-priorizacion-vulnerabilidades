package es.uclm.tfg.priorizacion.ranking;

import java.time.LocalDate;
import java.util.OptionalDouble;

import es.uclm.tfg.priorizacion.vulnerability.Cve;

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
		Cve cve = candidate.cve();
		if (cve.getSsvcExploitation() == null || cve.getSsvcAutomatable() == null
				|| cve.getSsvcTechnicalImpact() == null) {
			return OptionalDouble.empty();
		}
		SsvcDecision decision = SsvcTree.decide(cve.getSsvcExploitation(), cve.getSsvcAutomatable(),
				cve.getSsvcTechnicalImpact(), MissionWellbeing.of(candidate.services()));
		return OptionalDouble.of(decision.ordinal() * 10 + candidate.exploitation().epssOrZero().doubleValue());
	}

}
