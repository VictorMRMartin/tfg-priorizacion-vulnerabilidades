package es.uclm.tfg.priorizacion.web;

import static java.util.stream.Collectors.groupingBy;
import static java.util.stream.Collectors.mapping;
import static java.util.stream.Collectors.toList;
import static java.util.stream.Collectors.toMap;

import java.util.List;
import java.util.Map;

import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import es.uclm.tfg.priorizacion.control.Control;
import es.uclm.tfg.priorizacion.control.ControlCoverage;
import es.uclm.tfg.priorizacion.control.ControlCoverageRepository;
import es.uclm.tfg.priorizacion.control.ServiceControls;
import es.uclm.tfg.priorizacion.control.VulnerabilityManagementMode;
import es.uclm.tfg.priorizacion.resolution.Resolutions;
import es.uclm.tfg.priorizacion.scenario.BusinessService;
import es.uclm.tfg.priorizacion.scenario.BusinessServiceRepository;
import es.uclm.tfg.priorizacion.scenario.ComponentRepository;
import es.uclm.tfg.priorizacion.scenario.Scenario;
import es.uclm.tfg.priorizacion.scenario.ScenarioRepository;
import es.uclm.tfg.priorizacion.vulnerability.Cve;
import es.uclm.tfg.priorizacion.vulnerability.Finding;
import es.uclm.tfg.priorizacion.vulnerability.FindingRepository;

/**
 * The services and components of a scenario, the change of a service's valuation (S1-6) and the controls of each
 * service (S1-7). In a transaction, so the lazy links (service -> components -> the layers under them) can be
 * followed while the views are built.
 */
@Service
@Transactional
public class ScenarioQuery {

	private final ScenarioRepository scenarioRepository;
	private final BusinessServiceRepository serviceRepository;
	private final ComponentRepository componentRepository;
	private final FindingRepository findingRepository;
	private final ControlCoverageRepository coverageRepository;
	private final Resolutions resolutions;

	public ScenarioQuery(ScenarioRepository scenarioRepository, BusinessServiceRepository serviceRepository,
			ComponentRepository componentRepository, FindingRepository findingRepository,
			ControlCoverageRepository coverageRepository, Resolutions resolutions) {
		this.scenarioRepository = scenarioRepository;
		this.serviceRepository = serviceRepository;
		this.componentRepository = componentRepository;
		this.findingRepository = findingRepository;
		this.coverageRepository = coverageRepository;
		this.resolutions = resolutions;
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
		BusinessService service = requireService(scenarioCode, serviceCode);
		service.revalue(valuation.confidentiality(), valuation.integrity(), valuation.availability(),
				valuation.exposure());
		return ServiceView.of(service);
	}

	/** The controls of every service, with 8.8 counted as the mode says. */
	@Transactional(readOnly = true)
	public List<ServiceControlsView> controls(String scenarioCode, VulnerabilityManagementMode mode) {
		Map<String, List<Cve>> openCves = openCves(requireScenario(scenarioCode));
		Map<String, Map<Control, Integer>> declared = coverageRepository.findByServiceScenarioCode(scenarioCode).stream()
				.collect(groupingBy(c -> c.getService().getCode(),
						toMap(ControlCoverage::getControl, ControlCoverage::getCoverage)));
		return serviceRepository.findByScenarioCodeOrderByCode(scenarioCode).stream()
				.map(service -> ServiceControlsView.of(service, ServiceControls.of(service,
						declared.getOrDefault(service.getCode(), Map.of()), openCves, mode)))
				.toList();
	}

	/**
	 * Changes the coverage of the controls given (0-100 %); the others keep theirs.
	 * @throws ResponseStatusException 400 if a coverage is missing or outside 0-100 (nothing changes then), 404 if
	 *         the scenario or the service does not exist
	 */
	public ServiceControlsView declareCoverage(String scenarioCode, String serviceCode, Map<Control, Integer> coverage,
			VulnerabilityManagementMode mode) {
		BusinessService service = requireService(scenarioCode, serviceCode);
		coverage.forEach((control, percent) -> {
			if (percent == null) {
				throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "No coverage for " + control.getCode());
			}
			try {
				coverageRepository.findByServiceAndControl(service, control).ifPresentOrElse(
						row -> row.change(percent),
						() -> coverageRepository.save(new ControlCoverage(service, control, percent)));
			}
			catch (IllegalArgumentException e) {
				throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
			}
		});
		return ServiceControlsView.of(service,
				ServiceControls.of(service, declared(service), openCves(service.getScenario()), mode));
	}

	private Map<Control, Integer> declared(BusinessService service) {
		return coverageRepository.findByService(service).stream()
				.collect(toMap(ControlCoverage::getControl, ControlCoverage::getCoverage));
	}

	/** Component code -> the CVEs found in it and not resolved. */
	private Map<String, List<Cve>> openCves(Scenario scenario) {
		return resolutions.pending(scenario.getCode(), findingRepository.findByComponentScenarioId(scenario.getId()))
				.stream()
				.collect(groupingBy(f -> f.getComponent().getCode(), mapping(Finding::getCve, toList())));
	}

	private Scenario requireScenario(String scenarioCode) {
		return scenarioRepository.findByCode(scenarioCode)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "No scenario '" + scenarioCode + "'"));
	}

	private BusinessService requireService(String scenarioCode, String serviceCode) {
		return serviceRepository.findByScenarioCodeAndCode(scenarioCode, serviceCode)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND,
						"Scenario '" + scenarioCode + "' has no service " + serviceCode));
	}

}
