package es.uclm.tfg.priorizacion.web;

import java.util.List;

import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import es.uclm.tfg.priorizacion.scenario.BusinessService;
import es.uclm.tfg.priorizacion.scenario.BusinessServiceRepository;
import es.uclm.tfg.priorizacion.scenario.ComponentRepository;
import es.uclm.tfg.priorizacion.scenario.ScenarioRepository;

/**
 * The services and components of a scenario, and the change of a service's valuation (S1-6). In a transaction,
 * so the lazy links (service -> components -> the layers under them) can be followed while the views are built.
 */
@Service
@Transactional
public class ScenarioQuery {

	private final ScenarioRepository scenarioRepository;
	private final BusinessServiceRepository serviceRepository;
	private final ComponentRepository componentRepository;

	public ScenarioQuery(ScenarioRepository scenarioRepository, BusinessServiceRepository serviceRepository,
			ComponentRepository componentRepository) {
		this.scenarioRepository = scenarioRepository;
		this.serviceRepository = serviceRepository;
		this.componentRepository = componentRepository;
	}

	@Transactional(readOnly = true)
	public List<ServiceView> services(String scenarioCode) {
		requireScenario(scenarioCode);
		return serviceRepository.findByScenarioCodeOrderByCode(scenarioCode).stream().map(ServiceView::of).toList();
	}

	@Transactional(readOnly = true)
	public List<ComponentView> components(String scenarioCode) {
		requireScenario(scenarioCode);
		return componentRepository.findByScenarioCodeOrderByCode(scenarioCode).stream().map(ComponentView::of)
				.toList();
	}

	public ServiceView revalue(String scenarioCode, String serviceCode, ValuationRequest valuation) {
		BusinessService service = serviceRepository.findByScenarioCodeAndCode(scenarioCode, serviceCode)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND,
						"Scenario '" + scenarioCode + "' has no service " + serviceCode));
		service.revalue(valuation.confidentiality(), valuation.integrity(), valuation.availability(),
				valuation.exposure());
		return ServiceView.of(service);
	}

	private void requireScenario(String scenarioCode) {
		if (scenarioRepository.findByCode(scenarioCode).isEmpty()) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "No scenario '" + scenarioCode + "'");
		}
	}

}
