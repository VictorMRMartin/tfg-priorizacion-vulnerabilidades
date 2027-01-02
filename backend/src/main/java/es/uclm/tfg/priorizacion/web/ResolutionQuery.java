package es.uclm.tfg.priorizacion.web;

import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import es.uclm.tfg.priorizacion.resolution.ResolutionChange;
import es.uclm.tfg.priorizacion.resolution.Resolutions;
import es.uclm.tfg.priorizacion.scenario.Scenario;
import es.uclm.tfg.priorizacion.scenario.ScenarioRepository;
import es.uclm.tfg.priorizacion.vulnerability.FindingRepository;

/** The resolved CVEs of a catalogue, their history, and marking one or opening it again (S3-2, RF-38). */
@Service
@Transactional
public class ResolutionQuery {

	private final ScenarioRepository scenarioRepository;
	private final FindingRepository findingRepository;
	private final Resolutions resolutions;

	public ResolutionQuery(ScenarioRepository scenarioRepository, FindingRepository findingRepository,
			Resolutions resolutions) {
		this.scenarioRepository = scenarioRepository;
		this.findingRepository = findingRepository;
		this.resolutions = resolutions;
	}

	/** @throws ResponseStatusException 404 if the catalogue does not exist, 400 if it has no day T */
	@Transactional(readOnly = true)
	public ResolutionsView resolutions(String scenarioCode) {
		return view(scenarioCode, cveIds(scenarioCode));
	}

	/**
	 * Marks a CVE as resolved in the whole catalogue, or opens it again.
	 * @throws ResponseStatusException 404 if the catalogue does not exist or has no such CVE before T, 400 if it has
	 *         no day T
	 */
	public ResolutionsView change(String scenarioCode, String cveId, boolean resolved) {
		Set<String> cveIds = cveIds(scenarioCode);
		if (!cveIds.contains(cveId)) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Scenario '" + scenarioCode + "' has no " + cveId);
		}
		resolutions.change(scenarioCode, cveId, resolved);
		return view(scenarioCode, cveIds);
	}

	/** A CVE NVD no longer gives for the catalogue stays in the history, but is not counted as resolved. */
	private ResolutionsView view(String scenarioCode, Set<String> cveIds) {
		Set<String> resolved = new TreeSet<>();
		List<ResolutionsView.Change> changes = new ArrayList<>();
		for (ResolutionChange change : resolutions.history(scenarioCode)) {
			if (!change.isResolved()) {
				resolved.remove(change.getCveId());
			}
			else if (cveIds.contains(change.getCveId())) {
				resolved.add(change.getCveId());
			}
			changes.add(new ResolutionsView.Change(change.getCveId(), change.isResolved(), change.getChangedAt(),
					resolved.size()));
		}
		return new ResolutionsView(scenarioCode, cveIds.size(), List.copyOf(resolved), changes.reversed());
	}

	/** The CVEs of the catalogue published before T: the ones the strategies rank. */
	private Set<String> cveIds(String scenarioCode) {
		Scenario scenario = scenarioRepository.findByCode(scenarioCode)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "No scenario '" + scenarioCode + "'"));
		if (scenario.getReferenceDate() == null) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
					"Scenario '" + scenarioCode + "' has no reference date");
		}
		Instant startOfT = scenario.getReferenceDate().atStartOfDay().toInstant(ZoneOffset.UTC);
		return findingRepository.findCveIdsPublishedBefore(scenario.getId(), startOfT);
	}

}
