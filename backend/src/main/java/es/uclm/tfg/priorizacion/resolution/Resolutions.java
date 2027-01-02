package es.uclm.tfg.priorizacion.resolution;

import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import es.uclm.tfg.priorizacion.vulnerability.Finding;

/** Which CVEs of a catalogue are resolved (S3-2, RF-38). The strategies only rank the others. */
@Service
@Transactional(readOnly = true)
public class Resolutions {

	private final ResolutionChangeRepository repository;

	public Resolutions(ResolutionChangeRepository repository) {
		this.repository = repository;
	}

	/** The history of a catalogue, the oldest change first. */
	public List<ResolutionChange> history(String scenarioCode) {
		return repository.findByScenarioCodeOrderById(scenarioCode);
	}

	/** The ids of the CVEs resolved now: those whose last change says so. */
	public Set<String> resolved(String scenarioCode) {
		Set<String> resolved = new HashSet<>();
		for (ResolutionChange change : history(scenarioCode)) {
			if (change.isResolved()) {
				resolved.add(change.getCveId());
			}
			else {
				resolved.remove(change.getCveId());
			}
		}
		return resolved;
	}

	/** The findings whose CVE is not resolved in the catalogue. */
	public List<Finding> pending(String scenarioCode, List<Finding> findings) {
		Set<String> resolved = resolved(scenarioCode);
		return resolved.isEmpty() ? findings
				: findings.stream().filter(f -> !resolved.contains(f.getCve().getId())).toList();
	}

	/** Marks a CVE as resolved or opens it again; if it already was so, nothing is added to the history. */
	@Transactional
	public void change(String scenarioCode, String cveId, boolean resolved) {
		if (resolved(scenarioCode).contains(cveId) != resolved) {
			repository.save(new ResolutionChange(scenarioCode, cveId, resolved, Instant.now()));
		}
	}

}
