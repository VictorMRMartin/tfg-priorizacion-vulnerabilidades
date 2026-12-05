package es.uclm.tfg.priorizacion.web;

import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import es.uclm.tfg.priorizacion.scenario.BusinessService;
import es.uclm.tfg.priorizacion.scenario.BusinessServiceRepository;
import es.uclm.tfg.priorizacion.scenario.Component;
import es.uclm.tfg.priorizacion.scenario.ComponentRepository;
import es.uclm.tfg.priorizacion.scenario.Criticality;
import es.uclm.tfg.priorizacion.scenario.Exposure;
import es.uclm.tfg.priorizacion.vulnerability.Cve;
import es.uclm.tfg.priorizacion.vulnerability.EpssScore;
import es.uclm.tfg.priorizacion.vulnerability.EpssScoreRepository;
import es.uclm.tfg.priorizacion.vulnerability.Finding;
import es.uclm.tfg.priorizacion.vulnerability.FindingRepository;
import es.uclm.tfg.priorizacion.vulnerability.KevEntry;
import es.uclm.tfg.priorizacion.vulnerability.KevEntryRepository;

/**
 * Reads what the proof of concept saved, for the frontend. Read-only transaction: the entities' lazy links
 * (finding -> component -> scenario) can be followed while the views are built.
 */
@Service
@Transactional(readOnly = true)
public class SourcesQuery {

	private final ComponentRepository componentRepository;
	private final BusinessServiceRepository serviceRepository;
	private final FindingRepository findingRepository;
	private final EpssScoreRepository epssScoreRepository;
	private final KevEntryRepository kevEntryRepository;

	public SourcesQuery(ComponentRepository componentRepository, BusinessServiceRepository serviceRepository,
			FindingRepository findingRepository,
			EpssScoreRepository epssScoreRepository, KevEntryRepository kevEntryRepository) {
		this.componentRepository = componentRepository;
		this.serviceRepository = serviceRepository;
		this.findingRepository = findingRepository;
		this.epssScoreRepository = epssScoreRepository;
		this.kevEntryRepository = kevEntryRepository;
	}

	/**
	 * One row per component, as the sprint 0 page shows assets. Since S1-6 the valuation belongs to the services:
	 * a component shows the services its CVEs reach, the most exposed position and the highest criticality of them.
	 */
	public List<AssetView> assets() {
		Map<Long, Long> cvesByComponent = findingRepository.findAll().stream()
				.collect(Collectors.groupingBy(f -> f.getComponent().getId(), Collectors.counting()));
		Map<Long, List<BusinessService>> servicesByComponent = new HashMap<>();
		for (BusinessService service : serviceRepository.findAll(Sort.by("code"))) {
			for (Component component : service.allComponents()) {
				servicesByComponent.computeIfAbsent(component.getId(), id -> new ArrayList<>()).add(service);
			}
		}
		return componentRepository.findAll().stream()
				.sorted(Comparator.comparing((Component c) -> c.getScenario().getCode()).thenComparing(Component::getCode))
				.map(c -> assetView(c, servicesByComponent.getOrDefault(c.getId(), List.of()),
						cvesByComponent.getOrDefault(c.getId(), 0L)))
				.toList();
	}

	public List<FindingView> findings() {
		return findingRepository.findAll().stream()
				.map(this::findingView)
				.sorted(Comparator.comparing(FindingView::scenario).thenComparing(FindingView::asset)
						.thenComparing(FindingView::cve))
				.toList();
	}

	private static AssetView assetView(Component component, List<BusinessService> services, long cves) {
		// cpe:2.3:a:apache:http_server:2.4.58:*:... -> vendor apache, product http_server, version 2.4.58
		String[] cpe = component.getCpe().split(":");
		return new AssetView(component.getScenario().getCode(), component.getScenario().getReferenceDate(),
				component.getCode(), services.stream().map(BusinessService::getName).collect(Collectors.joining("; ")),
				part(cpe, 3), part(cpe, 4), part(cpe, 5), component.getCpe(),
				Exposure.mostExposed(services.stream().map(BusinessService::getExposure).toList()),
				Criticality.highest(services.stream().map(BusinessService::criticality).toList()), cves);
	}

	private FindingView findingView(Finding finding) {
		Component component = finding.getComponent();
		Cve cve = finding.getCve();
		LocalDate t = component.getScenario().getReferenceDate();
		EpssScore epss = epssScoreRepository.findById(new EpssScore.Key(cve.getId(), t)).orElse(null);
		KevEntry kev = kevEntryRepository.findById(cve.getId()).orElse(null);
		LocalDate kevDate = kev == null ? null : kev.getDateAdded();
		return new FindingView(component.getScenario().getCode(), component.getCode(), cve.getId(),
				LocalDate.ofInstant(cve.getPublished(), ZoneOffset.UTC), cve.getCvssScore(), cve.getCvssSource(),
				epss == null ? null : epss.getEpss(), epss == null ? null : epss.getPercentile(),
				kevDate, kevDate != null && !kevDate.isAfter(t));
	}

	private static String part(String[] cpe, int index) {
		return index < cpe.length ? cpe[index] : null;
	}

}
