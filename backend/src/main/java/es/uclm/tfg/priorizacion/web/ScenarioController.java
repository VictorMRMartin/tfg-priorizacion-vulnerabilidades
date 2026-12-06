package es.uclm.tfg.priorizacion.web;

import java.util.List;
import java.util.Map;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import es.uclm.tfg.priorizacion.control.Control;
import es.uclm.tfg.priorizacion.control.VulnerabilityManagementMode;
import jakarta.validation.Valid;

/**
 * REST API of the services and components of a scenario (S1-6, RF-06 and RF-14) and of the controls of each
 * service (S1-7, RF-29). Answers JSON.
 */
@RestController
@RequestMapping("/api/scenarios/{scenario}")
public class ScenarioController {

	private final ScenarioQuery query;

	public ScenarioController(ScenarioQuery query) {
		this.query = query;
	}

	/** GET /api/scenarios/{scenario}/services: each service with its valuation, components and layers. */
	@GetMapping("/services")
	public List<ServiceView> services(@PathVariable String scenario) {
		return query.services(scenario);
	}

	/** GET /api/scenarios/{scenario}/components: each component with its type and the layer it runs on. */
	@GetMapping("/components")
	public List<ComponentView> components(@PathVariable String scenario) {
		return query.components(scenario);
	}

	/**
	 * PUT /api/scenarios/{scenario}/services/{service}/valuation with C, I, D and the exposure: changes how much
	 * the service is worth and where it sits, and answers the service with its new criticality.
	 */
	@PutMapping("/services/{service}/valuation")
	public ServiceView revalue(@PathVariable String scenario, @PathVariable String service,
			@Valid @RequestBody ValuationRequest valuation) {
		return query.revalue(scenario, service, valuation);
	}

	/**
	 * GET /api/scenarios/{scenario}/controls?mode=CALCULATED|DECLARED: the coverage of each control in each
	 * service, and what lowers the risk with that mode of 8.8 (CALCULATED if not given).
	 */
	@GetMapping("/controls")
	public List<ServiceControlsView> controls(@PathVariable String scenario,
			@RequestParam(defaultValue = "CALCULATED") VulnerabilityManagementMode mode) {
		return query.controls(scenario, mode);
	}

	/**
	 * PUT /api/scenarios/{scenario}/services/{service}/controls with {"NETWORK_SEGREGATION": 50, ...}: changes the
	 * coverage of the controls given (0-100 %) and answers the controls of the service.
	 */
	@PutMapping("/services/{service}/controls")
	public ServiceControlsView declareCoverage(@PathVariable String scenario, @PathVariable String service,
			@RequestBody Map<Control, Integer> coverage,
			@RequestParam(defaultValue = "CALCULATED") VulnerabilityManagementMode mode) {
		return query.declareCoverage(scenario, service, coverage, mode);
	}

}
