package es.uclm.tfg.priorizacion.ranking;

import java.math.BigDecimal;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import es.uclm.tfg.priorizacion.risk.Exploitation;
import es.uclm.tfg.priorizacion.scenario.BusinessService;
import es.uclm.tfg.priorizacion.scenario.Component;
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
	 * use them, its EPSS of day T and the day it entered KEV.
	 *
	 * @param services the services of the scenario
	 * @param findings the CVEs found in its components
	 * @param epss EPSS scores of the CVEs; only the ones of day T count
	 * @param kev the KEV catalogue
	 * @param referenceDate T
	 */
	public static List<Candidate> of(List<BusinessService> services, List<Finding> findings, List<EpssScore> epss,
			List<KevEntry> kev, LocalDate referenceDate) {
		Instant startOfT = referenceDate.atStartOfDay().toInstant(ZoneOffset.UTC);
		Map<String, BigDecimal> epssOnT = new LinkedHashMap<>();
		for (EpssScore score : epss) {
			if (score.getId().scoreDate().equals(referenceDate)) {
				epssOnT.put(score.getId().cveId(), score.getEpss());
			}
		}
		Map<String, LocalDate> inKevSince = new LinkedHashMap<>();
		for (KevEntry entry : kev) {
			inKevSince.put(entry.getCveId(), entry.getDateAdded());
		}

		Map<String, Cve> cves = new LinkedHashMap<>();
		Map<String, List<Component>> components = new LinkedHashMap<>();
		for (Finding finding : findings) {
			Cve cve = finding.getCve();
			if (!cve.getPublished().isBefore(startOfT)) {
				continue;
			}
			cves.putIfAbsent(cve.getId(), cve);
			List<Component> found = components.computeIfAbsent(cve.getId(), id -> new ArrayList<>());
			if (!found.contains(finding.getComponent())) {
				found.add(finding.getComponent());
			}
		}

		List<Candidate> candidates = new ArrayList<>();
		for (Cve cve : cves.values()) {
			List<Component> found = components.get(cve.getId());
			List<BusinessService> reached = services.stream()
					.filter(s -> s.allComponents().stream().anyMatch(found::contains))
					.toList();
			Exploitation exploitation = new Exploitation(epssOnT.get(cve.getId()),
					inKevSince.getOrDefault(cve.getId(), cve.getCisaExploitAdd()));
			candidates.add(new Candidate(cve, exploitation, found, reached));
		}
		return candidates;
	}

}
