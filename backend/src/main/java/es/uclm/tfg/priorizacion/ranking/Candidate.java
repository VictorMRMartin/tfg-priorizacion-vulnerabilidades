package es.uclm.tfg.priorizacion.ranking;

import java.util.List;

import es.uclm.tfg.priorizacion.risk.Exploitation;
import es.uclm.tfg.priorizacion.scenario.BusinessService;
import es.uclm.tfg.priorizacion.scenario.Component;
import es.uclm.tfg.priorizacion.vulnerability.Cve;

/**
 * A CVE of the scenario with what the strategies need to score it (S1-9). Each CVE is ranked once (decision 1),
 * with every component it was found in and every service it reaches.
 *
 * @param cve the CVE, with its CVSS score, impacts and publication date
 * @param exploitation its EPSS on day T and its date in KEV
 * @param components the components it was found in
 * @param services the services that use those components, directly or as a lower layer
 */
public record Candidate(Cve cve, Exploitation exploitation, List<Component> components,
		List<BusinessService> services) {

	public Candidate {
		components = List.copyOf(components);
		services = List.copyOf(services);
	}

}
