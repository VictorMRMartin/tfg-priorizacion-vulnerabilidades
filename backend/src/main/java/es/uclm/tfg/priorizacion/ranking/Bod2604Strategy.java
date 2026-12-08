package es.uclm.tfg.priorizacion.ranking;

import java.time.LocalDate;
import java.util.Optional;
import java.util.OptionalDouble;

import es.uclm.tfg.priorizacion.scenario.Exposure;

/**
 * S5 (BOD 26-04): the deadline of table 1 of CISA's directive, from whether the CVE is publicly exposed, whether it
 * was in KEV on day T and CISA's points "automatable" and "technical impact". The deadline decides the order; within
 * each deadline, the EPSS.
 */
public class Bod2604Strategy implements PrioritizationStrategy {

	private final LocalDate referenceDate;

	public Bod2604Strategy(LocalDate referenceDate) {
		this.referenceDate = referenceDate;
	}

	@Override
	public String id() {
		return "S5";
	}

	@Override
	public String name() {
		return "BOD 26-04";
	}

	/** The deadline's place (next upgrade 0 to 3 days and forensic triage 4) times 10, plus the EPSS (0 to 1). */
	@Override
	public OptionalDouble score(Candidate candidate) {
		return deadline(candidate)
				.map(d -> OptionalDouble.of(d.ordinal() * 10 + candidate.exploitation().epssOrZero().doubleValue()))
				.orElse(OptionalDouble.empty());
	}

	/** The deadline: "3 días y triaje forense", "3 días", "14 días", "60 días" or "En la próxima actualización". */
	@Override
	public String label(Candidate candidate) {
		return deadline(candidate).map(Bod2604Deadline::label).orElse(null);
	}

	/** As in S4 (SSVC): true if NVD lacks CISA's points for this CVE and they were approximated. */
	@Override
	public boolean approximated(Candidate candidate) {
		return SsvcPoints.of(candidate, referenceDate).map(SsvcPoints::approximated).orElse(false);
	}

	private Optional<Bod2604Deadline> deadline(Candidate candidate) {
		return SsvcPoints.of(candidate, referenceDate).map(points -> Bod2604.deadline(exposed(candidate),
				inKev(candidate), points.automatable(), points.technicalImpact()));
	}

	/** Publicly exposed: it reaches a service in the DMZ, reachable from the Internet. */
	private static boolean exposed(Candidate candidate) {
		return candidate.services().stream().anyMatch(s -> s.getExposure() == Exposure.DMZ);
	}

	private boolean inKev(Candidate candidate) {
		LocalDate inKevSince = candidate.exploitation().inKevSince();
		return inKevSince != null && !inKevSince.isAfter(referenceDate);
	}

}
