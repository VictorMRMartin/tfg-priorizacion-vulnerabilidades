package es.uclm.tfg.priorizacion.risk;

import java.time.LocalDate;
import java.util.Map;

import es.uclm.tfg.priorizacion.scenario.Exposure;

/**
 * The parameters of S3 (MARISMA risk) the panel can change (S1-10).
 *
 * @param exposureFactors how reachable a service is from where it sits (D4)
 * @param aggregation how C, I and A become one impact (D8)
 * @param weights the weight of each dimension in the weighted sum (D8)
 * @param referenceDate the day T the risk is worked out for (RF-15)
 */
public record RiskParameters(Map<Exposure, Double> exposureFactors, Aggregation aggregation,
		DimensionWeights weights, LocalDate referenceDate) {

	/** D4: Internet or DMZ 1, LAN 0.5, isolated 0.1. No paper gives these numbers, so the panel can change them. */
	public static final Map<Exposure, Double> DEFAULT_EXPOSURE_FACTORS = Map.of(
			Exposure.DMZ, 1.0,
			Exposure.LAN, 0.5,
			Exposure.ISOLATED, 0.1);

	public RiskParameters {
		exposureFactors = Map.copyOf(exposureFactors);
	}

	/** The defaults of D4 and D8 on day T. */
	public static RiskParameters defaults(LocalDate referenceDate) {
		return new RiskParameters(DEFAULT_EXPOSURE_FACTORS, Aggregation.MAX, DimensionWeights.EQUAL, referenceDate);
	}

	public double exposureFactor(Exposure exposure) {
		return exposureFactors.get(exposure);
	}

}
