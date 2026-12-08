package es.uclm.tfg.priorizacion.risk;

import java.util.List;
import java.util.Optional;
import java.util.Set;

import es.uclm.tfg.priorizacion.control.Control;
import es.uclm.tfg.priorizacion.control.ServiceControls;
import es.uclm.tfg.priorizacion.control.Threat;
import es.uclm.tfg.priorizacion.risk.RiskResult.Risk;
import es.uclm.tfg.priorizacion.scenario.BusinessService;
import es.uclm.tfg.priorizacion.scenario.ComponentSet;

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
		if (!Impact.isKnown(found.cve())) {
			return Optional.empty();
		}
		double impact = Impact.of(found.cve(), service, parameters.aggregation(), parameters.weights());
		double probability = found.exploitation().probability(parameters.referenceDate());
		double pureVulnerability = parameters.exposureFactor(service.getExposure());
		double residualVulnerability = pureVulnerability * uncoveredByControls(found, controls);
		return Optional.of(new RiskResult(found.cve().getId(), found.component().getCode(), service.getCode(),
				risk(impact, probability, pureVulnerability), risk(impact, probability, residualVulnerability)));
	}

	/**
	 * R = impact x probability x vulnerability. MARISMA gives the degradation as a percentage and here it is a
	 * fraction (D2), hence the 100: the risk still goes from 0 to 500.
	 */
	private static Risk risk(double impact, double probability, double vulnerability) {
		return new Risk(100 * impact * probability * vulnerability);
	}

	/**
	 * The risk of a service (D6): every CVE found in one of its components, or in a layer under them, and the
	 * highest of their risks. CVEs of components the service does not use are left out.
	 */
	public ServiceRisk serviceRisk(BusinessService service, ServiceControls controls, List<CveInComponent> found) {
		ComponentSet layers = new ComponentSet(service.allComponents());
		List<RiskResult> risks = found.stream()
				.filter(f -> layers.contains(f.component()))
				.map(f -> risk(f, service, controls))
				.flatMap(Optional::stream)
				.toList();
		return new ServiceRisk(service.getCode(), risks);
	}

	/**
	 * D5: what the controls leave uncovered, the product of (1 - coverage) of every control that slows one of the
	 * threats of the CVE and whose condition holds for it. Times the exposure, it is the residual vulnerability.
	 */
	private static double uncoveredByControls(CveInComponent found, ServiceControls controls) {
		Set<Threat> threats = Threat.of(found.cve());
		double uncovered = 1;
		for (Control control : Control.values()) {
			boolean counts = threats.stream().anyMatch(t -> control.slows(t, found.cve(), found.component()));
			if (counts) {
				uncovered *= 1 - controls.effective(control) / 100.0;
			}
		}
		return uncovered;
	}

}
