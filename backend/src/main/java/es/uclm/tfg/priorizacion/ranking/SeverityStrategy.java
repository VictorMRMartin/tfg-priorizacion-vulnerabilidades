package es.uclm.tfg.priorizacion.ranking;

import java.math.BigDecimal;
import java.util.OptionalDouble;

/** S1 (gravedad, CVSS): the CVSS base score, the usual practice the other strategies are compared with. */
public class SeverityStrategy implements PrioritizationStrategy {

	@Override
	public String id() {
		return "S1";
	}

	@Override
	public String name() {
		return "gravedad, CVSS";
	}

	@Override
	public OptionalDouble score(Candidate candidate) {
		BigDecimal cvss = candidate.cve().getCvssScore();
		return cvss == null ? OptionalDouble.empty() : OptionalDouble.of(cvss.doubleValue());
	}

}
