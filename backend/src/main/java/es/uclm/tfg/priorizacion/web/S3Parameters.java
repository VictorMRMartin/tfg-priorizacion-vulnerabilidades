package es.uclm.tfg.priorizacion.web;

import java.time.LocalDate;
import java.util.Map;

import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

import es.uclm.tfg.priorizacion.control.VulnerabilityManagementMode;
import es.uclm.tfg.priorizacion.ranking.MarismaRiskStrategy;
import es.uclm.tfg.priorizacion.risk.Aggregation;
import es.uclm.tfg.priorizacion.risk.DimensionWeights;
import es.uclm.tfg.priorizacion.risk.RiskParameters;
import es.uclm.tfg.priorizacion.scenario.Exposure;

/**
 * The parameters of S3 (riesgo MARISMA) that GET /api/ranking accepts, the ones the panel will change (S1-10).
 *
 * @param view the residual risk (default) or the pure one
 * @param mode how 8.8 counts (D5)
 * @param aggregation the worst dimension (default) or the weighted sum (D8)
 * @param weights the weight of C, I and A in the weighted sum
 * @param exposureFactors DMZ, LAN and isolated (D4)
 */
public record S3Parameters(MarismaRiskStrategy.View view, VulnerabilityManagementMode mode, Aggregation aggregation,
		DimensionWeights weights, Map<Exposure, Double> exposureFactors) {

	/**
	 * @throws ResponseStatusException 400 if a weight is negative, they are all 0, or an exposure factor is outside
	 *         0-1
	 */
	public S3Parameters {
		if (weights.confidentiality() < 0 || weights.integrity() < 0 || weights.availability() < 0
				|| weights.confidentiality() + weights.integrity() + weights.availability() == 0) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "The weights must be 0 or more, and not all 0");
		}
		exposureFactors.forEach((exposure, factor) -> {
			if (factor < 0 || factor > 1) {
				throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
						"The exposure factor of " + exposure + " must be from 0 to 1");
			}
		});
		exposureFactors = Map.copyOf(exposureFactors);
	}

	/**
	 * The defaults of GET /api/ranking, those of decisions D4, D5 and D8: the residual risk, 8.8 calculated, the worst
	 * dimension, equal weights and DMZ 1, LAN 0.5 and isolated 0.1. The dashboard uses them (S2-2).
	 */
	static S3Parameters defaults() {
		return new S3Parameters(MarismaRiskStrategy.View.RESIDUAL, VulnerabilityManagementMode.CALCULATED,
				Aggregation.MAX, new DimensionWeights(1, 1, 1),
				Map.of(Exposure.DMZ, 1.0, Exposure.LAN, 0.5, Exposure.ISOLATED, 0.1));
	}

	RiskParameters riskParameters(LocalDate referenceDate) {
		return new RiskParameters(exposureFactors, aggregation, weights, referenceDate);
	}

}
