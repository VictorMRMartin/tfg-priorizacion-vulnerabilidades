package es.uclm.tfg.priorizacion.web;

import static java.util.stream.Collectors.groupingBy;
import static java.util.stream.Collectors.mapping;
import static java.util.stream.Collectors.toList;
import static java.util.stream.Collectors.toMap;

import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;

import org.springframework.data.domain.Sort;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import es.uclm.tfg.priorizacion.ranking.Candidates;
import es.uclm.tfg.priorizacion.resolution.Resolutions;
import es.uclm.tfg.priorizacion.scenario.BusinessService;
import es.uclm.tfg.priorizacion.scenario.BusinessServiceRepository;
import es.uclm.tfg.priorizacion.scenario.Component;
import es.uclm.tfg.priorizacion.scenario.ComponentRepository;
import es.uclm.tfg.priorizacion.scenario.ComponentSet;
import es.uclm.tfg.priorizacion.scenario.Scenario;
import es.uclm.tfg.priorizacion.scenario.ScenarioRepository;
import es.uclm.tfg.priorizacion.vulnerability.Cve;
import es.uclm.tfg.priorizacion.vulnerability.EpssScore;
import es.uclm.tfg.priorizacion.vulnerability.EpssScoreRepository;
import es.uclm.tfg.priorizacion.vulnerability.Finding;
import es.uclm.tfg.priorizacion.vulnerability.FindingRepository;
import es.uclm.tfg.priorizacion.vulnerability.KevEntry;
import es.uclm.tfg.priorizacion.vulnerability.KevEntryRepository;

/**
 * What the pages of the web interface show besides the order (S1-18): the catalogues loaded, the components of one
 * with their CVEs, its CVEs with their data on day T, and one CVE in detail with the chain from each device to it.
 * In a read-only transaction, so the lazy links (finding -> component -> the layers under it) can be followed.
 */
@Service
@Transactional(readOnly = true)
public class CatalogQuery {

	private final ScenarioRepository scenarioRepository;
	private final BusinessServiceRepository serviceRepository;
	private final ComponentRepository componentRepository;
	private final FindingRepository findingRepository;
	private final EpssScoreRepository epssRepository;
	private final KevEntryRepository kevRepository;
	private final Resolutions resolutions;

	public CatalogQuery(ScenarioRepository scenarioRepository, BusinessServiceRepository serviceRepository,
			ComponentRepository componentRepository, FindingRepository findingRepository,
			EpssScoreRepository epssRepository, KevEntryRepository kevRepository, Resolutions resolutions) {
		this.scenarioRepository = scenarioRepository;
		this.serviceRepository = serviceRepository;
		this.componentRepository = componentRepository;
		this.findingRepository = findingRepository;
		this.epssRepository = epssRepository;
		this.kevRepository = kevRepository;
		this.resolutions = resolutions;
	}

	/** Every catalogue, by its code, with how many services, components, CVEs and findings it has. */
	public List<ScenarioSummaryView> scenarios() {
		Map<Long, Long> services = counts(serviceRepository.countByScenario(), 1);
		Map<Long, Long> components = counts(componentRepository.countByScenario(), 1);
		List<Object[]> findingCounts = findingRepository.countByScenario();
		Map<Long, Long> findings = counts(findingCounts, 1);
		Map<Long, Long> cves = counts(findingCounts, 2);
		return scenarioRepository.findAll(Sort.by("code")).stream()
				.map(s -> new ScenarioSummaryView(s.getCode(), s.getName(), s.getSector(), s.getReferenceDate(),
						s.getSeed(), services.getOrDefault(s.getId(), 0L), components.getOrDefault(s.getId(), 0L),
						cves.getOrDefault(s.getId(), 0L), findings.getOrDefault(s.getId(), 0L)))
				.toList();
	}

	/**
	 * The components of a catalogue, by their code, each with its device, its services and its pending CVEs
	 * before T.
	 * @throws ResponseStatusException 404 if the catalogue does not exist, 400 if it has no day T
	 */
	public List<InventoryView> inventory(String scenarioCode) {
		Scenario scenario = requireScenario(scenarioCode);
		LocalDate t = referenceDate(scenario);
		Map<BusinessService, ComponentSet> layers = layers(serviceRepository.findByScenarioCodeOrderByCode(scenarioCode));
		List<Finding> findings = publishedBefore(resolutions.pending(scenarioCode,
				findingRepository.findByComponentScenarioId(scenario.getId())), t);
		Map<String, LocalDate> inKevSince = inKevSince(findings);
		Map<Long, List<Cve>> cvesByComponent = findings.stream()
				.collect(groupingBy(f -> f.getComponent().getId(), mapping(Finding::getCve, toList())));

		return componentRepository.findByScenarioCodeOrderByCode(scenarioCode).stream().map(component -> {
			List<Cve> cves = cvesByComponent.getOrDefault(component.getId(), List.of());
			String[] cpe = component.getCpe().split(":");
			return new InventoryView(component.getCode(), component.getName(), component.getType(),
					component.getCpe(), part(cpe, 3), part(cpe, 4), component.getVersion(), component.getVersionSource(),
					component.getRunsOn() == null ? null : component.getRunsOn().getCode(),
					component.stack().getLast().getCode(), component.isWebApplication(),
					servicesReaching(component, layers),
					(int) cves.stream().map(Cve::getId).distinct().count(),
					cves.stream().map(Cve::getCvssScore).filter(Objects::nonNull).max(Comparator.naturalOrder())
							.orElse(null),
					(int) cves.stream().map(Cve::getId).distinct()
							.filter(id -> inKevSince.get(id) != null && !inKevSince.get(id).isAfter(t)).count());
		}).toList();
	}

	/**
	 * The CVEs of a catalogue published before T, by their id, with their CVSS, their last EPSS up to T and their
	 * date in KEV: the same candidates the strategies rank (S1-9).
	 * @param componentCode only the CVEs found in this component; all of them if null
	 * @throws ResponseStatusException 404 if the catalogue does not exist, 400 if it has no day T
	 */
	public List<CveRowView> cves(String scenarioCode, String componentCode) {
		Scenario scenario = requireScenario(scenarioCode);
		LocalDate t = referenceDate(scenario);
		List<Finding> findings = findingRepository.findByComponentScenarioId(scenario.getId());
		if (componentCode != null) {
			findings = findings.stream().filter(f -> f.getComponent().getCode().equals(componentCode)).toList();
		}
		Set<String> cveIds = findings.stream().map(f -> f.getCve().getId()).collect(Collectors.toSet());
		List<EpssScore> epss = cveIds.isEmpty() ? List.of() : epssRepository.findLastUpTo(t, cveIds);
		Map<String, EpssScore> epssById = epss.stream()
				.collect(toMap(s -> s.getId().cveId(), Function.identity(), (first, second) -> first));
		return Candidates.of(serviceRepository.findByScenarioCodeOrderByCode(scenarioCode), findings, epss,
				kevRepository.findAllById(cveIds), t).stream()
				.map(candidate -> CveRowView.of(candidate, epssById.get(candidate.cve().getId()), t))
				.sorted(Comparator.comparing(CveRowView::cve))
				.toList();
	}

	/**
	 * One CVE of a catalogue in detail, with the chain from each device to each component it was found in.
	 * @throws ResponseStatusException 404 if the catalogue does not exist or the CVE was not found in it, 400 if
	 *         the catalogue has no day T
	 */
	public CveDetailView cve(String scenarioCode, String cveId) {
		Scenario scenario = requireScenario(scenarioCode);
		LocalDate t = referenceDate(scenario);
		List<Finding> findings = findingRepository.findByComponentScenarioIdAndCveId(scenario.getId(), cveId);
		if (findings.isEmpty()) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND,
					"Scenario '" + scenarioCode + "' has no " + cveId);
		}
		Cve cve = findings.getFirst().getCve();
		Map<BusinessService, ComponentSet> layers = layers(serviceRepository.findByScenarioCodeOrderByCode(scenarioCode));
		List<CveDetailView.Chain> chains = findings.stream()
				.map(Finding::getComponent)
				.sorted(Comparator.comparing(Component::getCode))
				.map(component -> new CveDetailView.Chain(component.getCode(),
						component.stack().reversed().stream().map(CveDetailView.Layer::of).toList(),
						servicesReaching(component, layers)))
				.toList();
		EpssScore epss = epssRepository.findLastUpTo(t, List.of(cveId)).stream().findFirst().orElse(null);
		return new CveDetailView(scenarioCode, t, cve.getId(), cve.getDescription(), cve.getVulnStatus(),
				cve.getPublished(), cve.getLastModified(), cve.getImportedAt(),
				new CveDetailView.Cvss(cve.getCvssScore(), cve.getCvssVersion(), cve.getCvssVector(), cve.getCvssSource(),
						cve.getAttackVector(), cve.getPrivilegesRequired(), cve.getConfidentialityImpact(),
						cve.getIntegrityImpact(), cve.getAvailabilityImpact()),
				ssvc(cve),
				epss == null ? null : new CveDetailView.Epss(epss.getEpss(), epss.getPercentile(),
						epss.getId().scoreDate(), epss.getModelVersion()),
				kev(cve, kevRepository.findById(cveId).orElse(null), t),
				chains);
	}

	private static CveDetailView.Ssvc ssvc(Cve cve) {
		if (cve.getSsvcExploitation() == null && cve.getSsvcAutomatable() == null
				&& cve.getSsvcTechnicalImpact() == null) {
			return null;
		}
		return new CveDetailView.Ssvc(cve.getSsvcExploitation(), cve.getSsvcAutomatable(), cve.getSsvcTechnicalImpact());
	}

	/** As in Candidates: the KEV catalogue first; if the CVE is not in it, the date NVD gives (cisaExploitAdd). */
	private static CveDetailView.Kev kev(Cve cve, KevEntry entry, LocalDate t) {
		if (entry != null) {
			return new CveDetailView.Kev(entry.getDateAdded(), !entry.getDateAdded().isAfter(t), "CISA KEV",
					entry.getVendorProject(), entry.getProduct(), entry.getVulnerabilityName(), entry.getDueDate(),
					entry.getKnownRansomwareUse());
		}
		if (cve.getCisaExploitAdd() != null) {
			return new CveDetailView.Kev(cve.getCisaExploitAdd(), !cve.getCisaExploitAdd().isAfter(t), "NVD", null,
					null, null, null, null);
		}
		return null;
	}

	/** The day each CVE entered KEV, as in Candidates: the KEV catalogue, or NVD's cisaExploitAdd. */
	private Map<String, LocalDate> inKevSince(List<Finding> findings) {
		Map<String, LocalDate> since = new HashMap<>();
		for (Finding finding : findings) {
			if (finding.getCve().getCisaExploitAdd() != null) {
				since.put(finding.getCve().getId(), finding.getCve().getCisaExploitAdd());
			}
		}
		Set<String> ids = findings.stream().map(f -> f.getCve().getId()).collect(Collectors.toSet());
		for (KevEntry entry : kevRepository.findAllById(ids)) {
			since.put(entry.getCveId(), entry.getDateAdded());
		}
		return since;
	}

	/** Only the findings of CVEs published before day T (00:00 UTC), as the strategies count them. */
	private static List<Finding> publishedBefore(List<Finding> findings, LocalDate t) {
		Instant startOfT = t.atStartOfDay().toInstant(ZoneOffset.UTC);
		return findings.stream().filter(f -> f.getCve().getPublished().isBefore(startOfT)).toList();
	}

	/** The layers of each service, worked out once (a big catalogue has thousands of components). */
	private static Map<BusinessService, ComponentSet> layers(List<BusinessService> services) {
		Map<BusinessService, ComponentSet> layers = new LinkedHashMap<>();
		for (BusinessService service : services) {
			layers.put(service, new ComponentSet(service.allComponents()));
		}
		return layers;
	}

	private static List<String> servicesReaching(Component component, Map<BusinessService, ComponentSet> layers) {
		return layers.entrySet().stream().filter(e -> e.getValue().contains(component))
				.map(e -> e.getKey().getCode()).toList();
	}

	/** Rows [scenario id, count...] of a count query -> scenario id -> the count in that column. */
	private static Map<Long, Long> counts(Collection<Object[]> rows, int column) {
		return rows.stream().collect(toMap(row -> (Long) row[0], row -> (Long) row[column]));
	}

	private Scenario requireScenario(String scenarioCode) {
		return scenarioRepository.findByCode(scenarioCode)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "No scenario '" + scenarioCode + "'"));
	}

	private static LocalDate referenceDate(Scenario scenario) {
		if (scenario.getReferenceDate() == null) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
					"Scenario '" + scenario.getCode() + "' has no reference date");
		}
		return scenario.getReferenceDate();
	}

	private static String part(String[] cpe, int index) {
		return index < cpe.length ? cpe[index] : null;
	}

}
