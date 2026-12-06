package es.uclm.tfg.priorizacion.risk;

import es.uclm.tfg.priorizacion.scenario.MageritLevel;
import es.uclm.tfg.priorizacion.vulnerability.CvssImpact;

/** The impact of a CVE on a business service (S1-8): the value of the service times the degradation of the CVE. */
public final class Impact {

	private Impact() {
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
