package es.uclm.tfg.priorizacion.ranking;

import java.time.LocalDate;
import java.util.Optional;
import java.util.OptionalDouble;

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

	/** True if NVD lacks any of CISA's three points for this CVE and they were approximated. */
	@Override
	public boolean approximated(Candidate candidate) {
		return SsvcPoints.of(candidate, referenceDate).map(SsvcPoints::approximated).orElse(false);
	}

	private Optional<SsvcDecision> decision(Candidate candidate) {
		return SsvcPoints.of(candidate, referenceDate).map(points -> SsvcTree.decide(points.exploitation(),
				points.automatable(), points.technicalImpact(), MissionWellbeing.of(candidate.services())));
	}

}
