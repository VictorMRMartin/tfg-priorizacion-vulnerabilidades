package es.uclm.tfg.priorizacion.risk;

import java.util.Optional;

import es.uclm.tfg.priorizacion.control.ServiceControls;
import es.uclm.tfg.priorizacion.risk.RiskResult.Risk;
import es.uclm.tfg.priorizacion.scenario.BusinessService;

/**
 * The risk of S3 (MARISMA risk), S1-8: R = 100 x impact x probability x vulnerability, from 0 to 500, following the
 * risk formula of the MARISMA metrics and decisions D2 to D8.
 */
public class MarismaRiskEngine {

	private final RiskParameters parameters;

	public MarismaRiskEngine(RiskParameters parameters) {
		this.parameters = parameters;
	}

	/** The pure and residual risk of a CVE for a service that uses its component, directly or as a lower layer. */
	public Optional<RiskResult> risk(CveInComponent found, BusinessService service, ServiceControls controls) {
		double impact = Impact.of(found.cve(), service, parameters.aggregation(), parameters.weights());
		double probability = found.exploitation().probability(parameters.referenceDate());
		double exposure = parameters.exposureFactor(service.getExposure());
		Risk pure = new Risk(100 * impact * probability * exposure);
		return Optional.of(new RiskResult(found.cve().getId(), found.component().getCode(), service.getCode(), pure,
				pure));
	}

}
