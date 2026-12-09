package es.uclm.tfg.priorizacion.risk;

import java.util.List;
import java.util.function.Function;

import es.uclm.tfg.priorizacion.risk.RiskResult.Risk;

/**
 * The risk of a business service (D6): the highest risk among its CVEs, in every layer it runs on. The number of
 * CVEs, which the maximum hides, goes next to it.
 *
 * @param serviceCode the service
 * @param cves the risk of each CVE that reaches it
 */
public record ServiceRisk(String serviceCode, List<RiskResult> cves) {

	public ServiceRisk {
		cves = List.copyOf(cves);
	}

	public Risk pure() {
		return highest(RiskResult::pure);
	}

	public Risk residual() {
		return highest(RiskResult::residual);
	}

	private Risk highest(Function<RiskResult, Risk> risk) {
		return new Risk(cves.stream().map(risk).mapToDouble(Risk::raw).max().orElse(0));
	}

}
