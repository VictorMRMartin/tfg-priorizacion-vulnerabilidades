package es.uclm.tfg.priorizacion.web;

import es.uclm.tfg.priorizacion.scenario.Component;
import es.uclm.tfg.priorizacion.scenario.ComponentType;

/**
 * A component of a scenario: its product version (CPE), its type, the code of the layer it runs on and whether it
 * is a web application (the WAF only counts on those).
 */
public record ComponentView(
		String code,
		String name,
		ComponentType type,
		String cpe,
		String version,
		String runsOn,
		boolean webApplication) {

	static ComponentView of(Component component) {
		return new ComponentView(component.getCode(), component.getName(), component.getType(), component.getCpe(),
				component.getVersion(), component.getRunsOn() == null ? null : component.getRunsOn().getCode(),
				component.isWebApplication());
	}

}
