package es.uclm.tfg.priorizacion.evaluation;

import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import es.uclm.tfg.priorizacion.scenario.Asset;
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
 * left half saved. Running the same scenario again replaces it (its assets and findings) instead of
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

	public SourcesPocStore(ScenarioRepository scenarioRepository, CveRepository cveRepository,
			FindingRepository findingRepository, KevEntryRepository kevEntryRepository,
			EpssScoreRepository epssScoreRepository) {
		this.scenarioRepository = scenarioRepository;
		this.cveRepository = cveRepository;
		this.findingRepository = findingRepository;
		this.kevEntryRepository = kevEntryRepository;
		this.epssScoreRepository = epssScoreRepository;
	}

	/**
	 * @param cveIdsByAsset asset code -> ids of the CVEs found for it (all present in cves)
	 */
	@Transactional
	public Scenario save(ScenarioFile file, Collection<Cve> cves, Map<String, List<String>> cveIdsByAsset,
			List<KevEntry> kev, List<EpssScore> epss) {
		// Same scenario code again: delete the old one (its assets go with it, and the database deletes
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
		for (ScenarioFile.AssetEntry entry : file.assets()) {
			scenario.addAsset(new Asset(entry.code(), entry.businessFunction(), entry.assetType(), entry.cpe(),
					entry.version(), entry.versionSource(), entry.exposure(), entry.confidentiality(),
					entry.integrity(), entry.availability(), entry.criticality()));
		}
		scenario = scenarioRepository.save(scenario);

		int findings = 0;
		for (Asset asset : scenario.getAssets()) {
			for (String cveId : cveIdsByAsset.getOrDefault(asset.getCode(), List.of())) {
				findingRepository.save(new Finding(asset, savedCves.get(cveId)));
				findings++;
			}
		}

		kevEntryRepository.saveAll(kev);
		epssScoreRepository.saveAll(epss);

		log.info("Saved scenario '{}' (id {}): {} assets, {} CVEs, {} findings, {} KEV entries, {} EPSS scores",
				scenario.getCode(), scenario.getId(), scenario.getAssets().size(), savedCves.size(), findings,
				kev.size(), epss.size());
		return scenario;
	}

}
