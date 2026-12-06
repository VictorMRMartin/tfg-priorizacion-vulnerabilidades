package es.uclm.tfg.priorizacion.web;

import java.util.Arrays;
import java.util.List;

import es.uclm.tfg.priorizacion.control.Control;
import es.uclm.tfg.priorizacion.control.ServiceControls;
import es.uclm.tfg.priorizacion.control.VulnerabilityManagementMode;
import es.uclm.tfg.priorizacion.scenario.BusinessService;

/**
 * The controls of one service (S1-7). For each control: what the organisation declares, what comes from the open
 * CVEs (only 8.8) and what lowers the risk with the chosen mode of 8.8.
 */
public record ServiceControlsView(
		String service,
		String name,
		VulnerabilityManagementMode mode,
		List<CoverageView> controls) {

	/** @param calculated only for 8.8: its coverage computed from the open CVEs; null for the other controls */
	public record CoverageView(Control control, String code, int declared, Integer calculated, int effective) {
	}

	static ServiceControlsView of(BusinessService service, ServiceControls controls) {
		List<CoverageView> coverage = Arrays.stream(Control.values())
				.map(c -> new CoverageView(c, c.getCode(), controls.declared(c),
						c == Control.VULNERABILITY_MANAGEMENT ? controls.calculatedVulnerabilityManagement() : null,
						controls.effective(c)))
				.toList();
		return new ServiceControlsView(service.getCode(), service.getName(), controls.mode(), coverage);
	}

}
