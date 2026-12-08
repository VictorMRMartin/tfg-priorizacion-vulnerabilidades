package es.uclm.tfg.priorizacion.ranking;

import java.math.BigDecimal;
import java.util.OptionalDouble;

/**
 * S6 (solo EPSS): the probability that the CVE is exploited in the next 30 days, without its severity. Compared with
 * S2 (CVSS × EPSS), it shows how much the severity adds when it is mixed in.
 */
public class EpssOnlyStrategy implements PrioritizationStrategy {

	@Override
	public String id() {
		return "S6";
	}

	@Override
	public String name() {
		return "solo EPSS";
	}

	/** Needs no CVSS; without EPSS the probability is 0 (decision 4). */
	@Override
	public OptionalDouble score(Candidate candidate) {
		BigDecimal epss = candidate.exploitation().epss();
		return OptionalDouble.of(epss == null ? 0 : epss.doubleValue());
	}

}
