package es.uclm.tfg.priorizacion.web;

import java.util.List;

import es.uclm.tfg.priorizacion.scenario.BusinessService;
import es.uclm.tfg.priorizacion.scenario.Component;
import es.uclm.tfg.priorizacion.scenario.Criticality;
import es.uclm.tfg.priorizacion.scenario.Exposure;
import es.uclm.tfg.priorizacion.scenario.MageritLevel;

/**
 * A service with its valuation: the codes of the components it uses (components) and of every layer its CVEs can
 * come through (layers: those components and what they run on, down to the device).
 */
public record ServiceView(
		String code,
		String name,
		MageritLevel confidentiality,
		MageritLevel integrity,
		MageritLevel availability,
		Exposure exposure,
		Criticality criticality,
		List<String> components,
		List<String> layers) {

	static ServiceView of(BusinessService service) {
		return new ServiceView(service.getCode(), service.getName(), service.getConfidentiality(),
				service.getIntegrity(), service.getAvailability(), service.getExposure(), service.criticality(),
				service.getComponents().stream().map(Component::getCode).toList(),
				service.allComponents().stream().map(Component::getCode).toList());
	}

}
