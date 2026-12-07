package es.uclm.tfg.priorizacion.ranking;

import java.math.BigDecimal;
import java.util.OptionalDouble;

/**
 * S2 (CVSS × EPSS): the severity of the CVE times the probability that it is exploited in the next 30 days. Without
 * CVSS there is nothing to multiply; without EPSS the probability is 0 (decision 4).
 */
public class SeverityByEpssStrategy implements PrioritizationStrategy {

	@Override
	public String id() {
		return "S2";
	}

	@Override
	public String name() {
		return "CVSS × EPSS";
	}

	@Override
	public OptionalDouble score(Candidate candidate) {
		BigDecimal cvss = candidate.cve().getCvssScore();
		if (cvss == null) {
			return OptionalDouble.empty();
		}
		BigDecimal epss = candidate.exploitation().epss();
		return OptionalDouble.of(epss == null ? 0 : cvss.multiply(epss).doubleValue());
	}

}
