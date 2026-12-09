package es.uclm.tfg.priorizacion.evaluation;

import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import es.uclm.tfg.priorizacion.control.Control;
import es.uclm.tfg.priorizacion.control.ControlCoverage;
import es.uclm.tfg.priorizacion.control.ControlCoverageRepository;
import es.uclm.tfg.priorizacion.scenario.BusinessService;
import es.uclm.tfg.priorizacion.scenario.Component;
import es.uclm.tfg.priorizacion.scenario.Scenario;
import es.uclm.tfg.priorizacion.scenario.ScenarioFile;
import es.uclm.tfg.priorizacion.scenario.ScenarioRepository;
import es.uclm.tfg.priorizacion.vulnerability.Cve;
import es.uclm.tfg.priorizacion.vulnerability.CveRepository;
import es.uclm.tfg.priorizacion.vulnerability.EpssScore;
import es.uclm.tfg.priorizacion.vulnerability.EpssScoreRepository;
import es.uclm.tfg.priorizacion.vulnerability.Finding;
import es.uclm.tfg.priorizacion.vulnerability.FindingRepository;
import es.uclm.tfg.priorizacion.vulnerability.KevEntry;
import es.uclm.tfg.priorizacion.vulnerability.KevEntryRepository;

/**
 * Saves what the source proof of concept gathered, all in one transaction: if anything fails, nothing is
 * left half saved. Running the same scenario again replaces it (its services, components and findings) instead of
 * failing on the unique code; CVEs, KEV and EPSS rows are shared, so they are inserted or updated.
 */
@Service
public class SourcesPocStore {

	private static final Logger log = LoggerFactory.getLogger(SourcesPocStore.class);

	private final ScenarioRepository scenarioRepository;
	private final CveRepository cveRepository;
	private final FindingRepository findingRepository;
	private final KevEntryRepository kevEntryRepository;
	private final EpssScoreRepository epssScoreRepository;
	private final ControlCoverageRepository controlCoverageRepository;

	public SourcesPocStore(ScenarioRepository scenarioRepository, CveRepository cveRepository,
			FindingRepository findingRepository, KevEntryRepository kevEntryRepository,
			EpssScoreRepository epssScoreRepository, ControlCoverageRepository controlCoverageRepository) {
		this.scenarioRepository = scenarioRepository;
		this.cveRepository = cveRepository;
		this.findingRepository = findingRepository;
		this.kevEntryRepository = kevEntryRepository;
		this.epssScoreRepository = epssScoreRepository;
		this.controlCoverageRepository = controlCoverageRepository;
	}

	/**
	 * @param file a normalized scenario file (services and components)
	 * @param cveIdsByComponent component code -> ids of the CVEs found for it (all present in cves)
	 */
	@Transactional
	public Scenario save(ScenarioFile file, Collection<Cve> cves, Map<String, List<String>> cveIdsByComponent,
			List<KevEntry> kev, List<EpssScore> epss) {
		// Same scenario code again: delete the old one (its services and components go with it, and the database deletes
		// their findings: on delete cascade)
		scenarioRepository.findByCode(file.code()).ifPresent(old -> {
			scenarioRepository.delete(old);
			scenarioRepository.flush();
		});

		Map<String, Cve> savedCves = new HashMap<>();
		for (Cve cve : cves) {
			savedCves.put(cve.getId(), cveRepository.save(cve));
		}

		Scenario scenario = new Scenario(file.code(), file.name(), file.sector(), file.referenceDate(), file.seed());
		Map<String, Component> components = new HashMap<>();
		for (ScenarioFile.ComponentEntry entry : file.components()) {
			Component component = scenario.addComponent(new Component(entry.code(), entry.name(), entry.cpe(),
					entry.version(), entry.versionSource()));
			if (entry.isWebApplication()) {
				component.markAsWebApplication();
			}
			components.put(entry.code(), component);
		}
		for (ScenarioFile.ComponentEntry entry : file.components()) {
			if (entry.runsOn() != null) {
				components.get(entry.code()).runOn(components.get(entry.runsOn()));
			}
		}
		for (ScenarioFile.ServiceEntry entry : file.services()) {
			BusinessService service = scenario.addService(new BusinessService(entry.code(), entry.name(),
					entry.confidentiality(), entry.integrity(), entry.availability(), entry.exposure()));
			entry.components().forEach(code -> service.addComponent(components.get(code)));
		}
		scenario = scenarioRepository.save(scenario);

		for (BusinessService service : scenario.getServices()) {
			ScenarioFile.ServiceEntry entry = file.services().stream()
					.filter(e -> e.code().equals(service.getCode())).findFirst().orElseThrow();
			entry.controls().forEach((name, coverage) -> controlCoverageRepository
					.save(new ControlCoverage(service, control(file, service, name), coverage)));
		}

		int findings = 0;
		for (Component component : scenario.getComponents()) {
			for (String cveId : cveIdsByComponent.getOrDefault(component.getCode(), List.of())) {
				findingRepository.save(new Finding(component, savedCves.get(cveId)));
				findings++;
			}
		}

		kevEntryRepository.saveAll(kev);
		epssScoreRepository.saveAll(epss);

		log.info("Saved scenario '{}' (id {}): {} services, {} components, {} CVEs, {} findings, {} KEV entries, "
				+ "{} EPSS scores", scenario.getCode(), scenario.getId(), scenario.getServices().size(),
				scenario.getComponents().size(), savedCves.size(), findings,
				kev.size(), epss.size());
		return scenario;
	}

	private static Control control(ScenarioFile file, BusinessService service, String name) {
		try {
			return Control.valueOf(name);
		}
		catch (IllegalArgumentException e) {
			throw new IllegalArgumentException("Scenario '" + file.code() + "': service " + service.getCode()
					+ " has an unknown control " + name + "; the controls are " + Arrays.toString(Control.values()), e);
		}
	}

}
