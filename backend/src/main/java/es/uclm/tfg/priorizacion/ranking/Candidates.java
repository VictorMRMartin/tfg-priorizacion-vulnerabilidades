package es.uclm.tfg.priorizacion.ranking;

import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import es.uclm.tfg.priorizacion.risk.Exploitation;
import es.uclm.tfg.priorizacion.scenario.BusinessService;
import es.uclm.tfg.priorizacion.scenario.Component;
import es.uclm.tfg.priorizacion.scenario.ComponentSet;
import es.uclm.tfg.priorizacion.vulnerability.Cve;
import es.uclm.tfg.priorizacion.vulnerability.EpssScore;
import es.uclm.tfg.priorizacion.vulnerability.Finding;
import es.uclm.tfg.priorizacion.vulnerability.KevEntry;

/** From the findings of a scenario to the CVEs to rank, as they stood on day T (S1-9, RF-15). */
public final class Candidates {

	private Candidates() {
	}

	/**
	 * Each CVE published before T once (decisions 1 and 6), with the components it was found in, the services that
	 * use them, its last EPSS up to day T and the day it entered KEV.
	 *
	 * @param services the services of the scenario
	 * @param findings the CVEs found in its components
	 * @param epss EPSS scores of the CVEs; for each CVE the last one up to T counts, a later one never does
	 * @param kev the KEV catalogue
	 * @param referenceDate T
	 */
	public static List<Candidate> of(List<BusinessService> services, List<Finding> findings, List<EpssScore> epss,
			List<KevEntry> kev, LocalDate referenceDate) {
		Instant startOfT = referenceDate.atStartOfDay().toInstant(ZoneOffset.UTC);
		Map<String, EpssScore> lastEpss = new LinkedHashMap<>();
		for (EpssScore score : epss) {
			if (!score.getId().scoreDate().isAfter(referenceDate)) {
				lastEpss.merge(score.getId().cveId(), score, Candidates::later);
			}
		}
		Map<String, LocalDate> inKevSince = new LinkedHashMap<>();
		for (KevEntry entry : kev) {
			inKevSince.put(entry.getCveId(), entry.getDateAdded());
		}

		Map<String, Cve> cves = new LinkedHashMap<>();
		Map<String, List<Component>> components = new LinkedHashMap<>();
		Map<String, ComponentSet> alreadyFound = new HashMap<>();
		for (Finding finding : findings) {
			Cve cve = finding.getCve();
			if (!cve.getPublished().isBefore(startOfT)) {
				continue;
			}
			cves.putIfAbsent(cve.getId(), cve);
			if (alreadyFound.computeIfAbsent(cve.getId(), id -> new ComponentSet()).add(finding.getComponent())) {
				components.computeIfAbsent(cve.getId(), id -> new ArrayList<>()).add(finding.getComponent());
			}
		}

		Map<BusinessService, ComponentSet> layers = new LinkedHashMap<>();
		for (BusinessService service : services) {
			layers.put(service, new ComponentSet(service.allComponents()));
		}

		List<Candidate> candidates = new ArrayList<>();
		for (Cve cve : cves.values()) {
			List<Component> found = components.get(cve.getId());
			List<BusinessService> reached = services.stream()
					.filter(s -> found.stream().anyMatch(layers.get(s)::contains))
					.toList();
			EpssScore score = lastEpss.get(cve.getId());
			Exploitation exploitation = new Exploitation(score == null ? null : score.getEpss(),
					inKevSince.getOrDefault(cve.getId(), cve.getCisaExploitAdd()));
			candidates.add(new Candidate(cve, exploitation, found, reached));
		}
		return candidates;
	}

	private static EpssScore later(EpssScore kept, EpssScore other) {
		return other.getId().scoreDate().isAfter(kept.getId().scoreDate()) ? other : kept;
	}

}
