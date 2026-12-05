package es.uclm.tfg.priorizacion.web;

import es.uclm.tfg.priorizacion.scenario.Component;
import es.uclm.tfg.priorizacion.scenario.ComponentType;

/** A component of a scenario: its product version (CPE), its type and the code of the layer it runs on. */
public record ComponentView(
		String code,
		String name,
		ComponentType type,
		String cpe,
		String version,
		String runsOn) {

	static ComponentView of(Component component) {
		return new ComponentView(component.getCode(), component.getName(), component.getType(), component.getCpe(),
				component.getVersion(), component.getRunsOn() == null ? null : component.getRunsOn().getCode());
	}

}
