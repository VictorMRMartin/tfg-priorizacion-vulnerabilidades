package es.uclm.tfg.priorizacion.risk;

import es.uclm.tfg.priorizacion.scenario.BusinessService;
import es.uclm.tfg.priorizacion.scenario.MageritLevel;
import es.uclm.tfg.priorizacion.vulnerability.Cve;
import es.uclm.tfg.priorizacion.vulnerability.CvssImpact;

/** The impact of a CVE on a business service (S1-8): the value of the service times the degradation of the CVE. */
public final class Impact {

	private Impact() {
	}

	/** The impact of the CVE on the service, from 0 to 5, aggregated over C, I and A as D8 says. */
	public static double of(Cve cve, BusinessService service, Aggregation aggregation, DimensionWeights weights) {
		double c = value(service.getConfidentiality()) * degradation(cve.getConfidentialityImpact());
		double i = value(service.getIntegrity()) * degradation(cve.getIntegrityImpact());
		double a = value(service.getAvailability()) * degradation(cve.getAvailabilityImpact());
		return switch (aggregation) {
			case MAX -> Math.max(c, Math.max(i, a));
			case WEIGHTED_SUM -> (weights.confidentiality() * c + weights.integrity() * i + weights.availability() * a)
					/ (weights.confidentiality() + weights.integrity() + weights.availability());
		};
	}

	/** Decision 5: without its CVSS impacts on C, I and A (not analysed yet) a CVE has no S3 risk. */
	public static boolean isKnown(Cve cve) {
		return cve.getConfidentialityImpact() != null && cve.getIntegrityImpact() != null
				&& cve.getAvailabilityImpact() != null;
	}

	/** D2: high 100 %, low 40 % (the ratio of the low and high weights of CVSS), none 0 %. */
	public static double degradation(CvssImpact impact) {
		return switch (impact) {
			case HIGH -> 1;
			case LOW -> 0.4;
			case NONE -> 0;
		};
	}

	/** Decision 3: MAGERIT's MB, B, M, A and MA are 1 to 5. */
	public static int value(MageritLevel level) {
		return switch (level) {
			case VERY_LOW -> 1;
			case LOW -> 2;
			case MEDIUM -> 3;
			case HIGH -> 4;
			case VERY_HIGH -> 5;
		};
	}

}
