package es.uclm.tfg.priorizacion.evaluation;

import java.math.BigDecimal;
import java.nio.file.Path;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.Function;
import java.util.function.IntConsumer;
import java.util.stream.Collectors;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import es.uclm.tfg.priorizacion.config.AppProperties;
import es.uclm.tfg.priorizacion.scenario.Criticality;
import es.uclm.tfg.priorizacion.scenario.Exposure;
import es.uclm.tfg.priorizacion.scenario.ScenarioFile;
import es.uclm.tfg.priorizacion.sources.epss.EpssReader;
import es.uclm.tfg.priorizacion.sources.kev.KevReader;
import es.uclm.tfg.priorizacion.sources.nvd.NvdClient;
import es.uclm.tfg.priorizacion.sources.nvd.NvdCveMapper;
import es.uclm.tfg.priorizacion.vulnerability.Cve;
import es.uclm.tfg.priorizacion.vulnerability.EpssScore;
import es.uclm.tfg.priorizacion.vulnerability.KevEntry;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Proof of concept of the sources (S0-4), on one scenario file:
 * <ol>
 * <li>read escenario.json (T, the services and the components with their CPE);</li>
 * <li>for each component, NvdClient.findVulnerableCves(cpe), once per CPE; keep CVEs published before T,
 * CvssSelector picks the score;</li>
 * <li>EPSS of day T for those CVEs;</li>
 * <li>KEV: in the catalog at T (dateAdded &lt;= T) and added after T;</li>
 * <li>save scenario, services, components, CVEs, EPSS, KEV and findings in PostgreSQL;</li>
 * <li>write {dataDir}/out/&lt;scenario&gt;.csv with one row per finding, and print a summary.</li>
 * </ol>
 */
@Component
public class SourcesPoc {

	private static final Logger log = LoggerFactory.getLogger(SourcesPoc.class);

	private static final int TOP = 5;

	private final AppProperties properties;
	private final JsonMapper jsonMapper;
	private final NvdClient nvdClient;
	private final NvdCveMapper cveMapper;
	private final EpssReader epssReader;
	private final KevReader kevReader;
	private final SourcesPocStore store;

	public SourcesPoc(AppProperties properties, JsonMapper jsonMapper, NvdClient nvdClient, NvdCveMapper cveMapper,
			EpssReader epssReader, KevReader kevReader, SourcesPocStore store) {
		this.properties = properties;
		this.jsonMapper = jsonMapper;
		this.nvdClient = nvdClient;
		this.cveMapper = cveMapper;
		this.epssReader = epssReader;
		this.kevReader = kevReader;
		this.store = store;
	}

	/** What a load is doing, for the web page that started it (S2-1); the command line does not listen. */
	@FunctionalInterface
	public interface Progress {

		Progress NONE = (step, done, total) -> {
		};

		/** The load is at this step, with done of total things in it (components for NVD; 0 of 1 otherwise). */
		void step(LoadStep step, int done, int total);
	}

	/** What a load left in the database. */
	public record Result(String code, int components, int cves, int findings) {
	}

	public Result run(Path scenarioFile) {
		return run(scenarioFile, Progress.NONE);
	}

	public Result run(Path scenarioFile, Progress progress) {
		// 1. Read the scenario
		ScenarioFile scenario = jsonMapper.readValue(scenarioFile.toFile(), ScenarioFile.class).normalized();
		LocalDate t = scenario.referenceDate();
		log.info("Scenario '{}' ({}), T = {}, {} services, {} components, from {}", scenario.name(), scenario.code(), t,
				scenario.services().size(), scenario.components().size(), scenarioFile.toAbsolutePath().normalize());

		// 2. NVD: CVEs of each component's CPE, keeping those already published at T (00:00 UTC)
		int total = scenario.components().size();
		progress.step(LoadStep.NVD, 0, total);
		Map<String, Cve> cves = new LinkedHashMap<>();
		Map<String, List<String>> cveIdsByComponent = findCves(scenario.components(), t, nvdClient::findVulnerableCves,
				cveMapper, cves, done -> progress.step(LoadStep.NVD, done, total));

		// 3. EPSS of day T, only for our CVEs
		progress.step(LoadStep.EPSS, 0, 1);
		Map<String, EpssScore> epssByCve = epssReader.read(epssReader.download(t), cves::containsKey).stream()
				.collect(Collectors.toMap(score -> score.getId().cveId(), Function.identity()));

		// 4. KEV: today's catalog; dateAdded says whether each entry was there at T
		progress.step(LoadStep.KEV, 0, 1);
		List<KevEntry> kev = kevReader.read(kevReader.download());
		Map<String, KevEntry> kevByCve = kev.stream()
				.collect(Collectors.toMap(KevEntry::getCveId, Function.identity(), (first, second) -> first));

		// 5. Save everything in PostgreSQL
		progress.step(LoadStep.SAVE, 0, 1);
		store.save(scenario, cves.values(), cveIdsByComponent, kev, List.copyOf(epssByCve.values()));

		// 6. One row per finding -> CSV + summary
		Map<String, List<ScenarioFile.ServiceEntry>> servicesByComponent = scenario.servicesByComponent();
		List<PocRow> rows = new ArrayList<>();
		for (ScenarioFile.ComponentEntry component : scenario.components()) {
			List<ScenarioFile.ServiceEntry> services = servicesByComponent.get(component.code());
			for (String cveId : cveIdsByComponent.get(component.code())) {
				rows.add(row(services, component, cves.get(cveId), epssByCve.get(cveId), kevByCve.get(cveId), t));
			}
		}
		Path csv = properties.dataPath().resolve("out").resolve(scenario.code() + ".csv");
		PocCsv.write(csv, rows);
		log.info("Wrote {} rows to {}", rows.size(), csv.toAbsolutePath().normalize());

		printSummary(scenario, servicesByComponent, rows);
		return new Result(scenario.code(), scenario.components().size(), cves.size(), rows.size());
	}

	/**
	 * The CVEs of each component's CPE in NVD, keeping those already published at T (00:00 UTC). NVD is asked once per
	 * CPE: the workstations of a generated catalogue (S1-17) share their Windows and their browser.
	 * @param nvd  the CVEs NVD gives for a CPE
	 * @param cves filled with every CVE kept, by its id
	 * @return the ids of the CVEs kept for each component, by the component's code
	 */
	static Map<String, List<String>> findCves(List<ScenarioFile.ComponentEntry> components, LocalDate t,
			Function<String, List<JsonNode>> nvd, NvdCveMapper cveMapper, Map<String, Cve> cves) {
		return findCves(components, t, nvd, cveMapper, cves, done -> {
		});
	}

	/** The same, telling componentDone how many components are done after each one. */
	static Map<String, List<String>> findCves(List<ScenarioFile.ComponentEntry> components, LocalDate t,
			Function<String, List<JsonNode>> nvd, NvdCveMapper cveMapper, Map<String, Cve> cves,
			IntConsumer componentDone) {
		Instant startOfT = t.atStartOfDay(ZoneOffset.UTC).toInstant();
		Map<String, List<JsonNode>> byCpe = new HashMap<>();
		Map<String, List<String>> cveIdsByComponent = new LinkedHashMap<>();
		for (ScenarioFile.ComponentEntry component : components) {
			boolean asked = byCpe.containsKey(component.cpe());
			List<JsonNode> all = byCpe.computeIfAbsent(component.cpe(), nvd);
			List<String> ids = new ArrayList<>();
			for (JsonNode node : all) {
				Cve cve = cveMapper.toCve(node);
				if (cve.getPublished().isBefore(startOfT)) {
					cves.putIfAbsent(cve.getId(), cve);
					ids.add(cve.getId());
				}
			}
			cveIdsByComponent.put(component.code(), ids);
			log.info("{}: {} CVEs in NVD{}, {} published before T", component.code(), all.size(),
					asked ? " (same CPE as before, not asked again)" : "", ids.size());
			componentDone.accept(cveIdsByComponent.size());
		}
		return cveIdsByComponent;
	}

	/**
	 * The services, exposure and criticality of a row are those of the services the component's CVEs reach:
	 * the most exposed position and the highest criticality among them.
	 * @param services the services of the component (ScenarioFile.servicesByComponent)
	 */
	private static PocRow row(List<ScenarioFile.ServiceEntry> services, ScenarioFile.ComponentEntry component, Cve cve,
			EpssScore epss, KevEntry kev, LocalDate t) {
		return new PocRow(component.code(), serviceNames(services), mostExposed(services), highestCriticality(services),
				cve.getId(), LocalDate.ofInstant(cve.getPublished(), ZoneOffset.UTC),
				cve.getCvssScore(), cve.getCvssVersion(), cve.getCvssSource(),
				epss == null ? null : epss.getEpss(), epss == null ? null : epss.getPercentile(),
				kev == null ? null : kev.getDateAdded(), t);
	}

	private static String serviceNames(List<ScenarioFile.ServiceEntry> services) {
		return services.stream().map(ScenarioFile.ServiceEntry::name).collect(Collectors.joining("; "));
	}

	private static Exposure mostExposed(List<ScenarioFile.ServiceEntry> services) {
		return Exposure.mostExposed(services.stream().map(ScenarioFile.ServiceEntry::exposure).toList());
	}

	private static Criticality highestCriticality(List<ScenarioFile.ServiceEntry> services) {
		return Criticality.highest(services.stream()
				.map(s -> Criticality.of(s.confidentiality(), s.integrity(), s.availability())).toList());
	}

	private static void printSummary(ScenarioFile scenario,
			Map<String, List<ScenarioFile.ServiceEntry>> servicesByComponent, List<PocRow> rows) {
		log.info("===== Summary: '{}', T = {} =====", scenario.name(), scenario.referenceDate());
		Map<String, List<PocRow>> rowsByComponent = rows.stream().collect(Collectors.groupingBy(PocRow::component));
		for (ScenarioFile.ComponentEntry component : scenario.components()) {
			List<PocRow> own = rowsByComponent.getOrDefault(component.code(), List.of());
			Map<String, Long> bySource = own.stream().collect(Collectors.groupingBy(
					r -> r.cvssSource() == null ? "none" : r.cvssSource(), TreeMap::new, Collectors.counting()));
			long withEpss = own.stream().filter(r -> r.epss() != null).count();
			List<ScenarioFile.ServiceEntry> services = servicesByComponent.get(component.code());
			log.info("{} {} [{}: {}, criticality {}]: {} CVEs | CVSS source {} | EPSS {}/{} | KEV at T {} | KEV after T {}",
					component.code(), component.name(), serviceNames(services), mostExposed(services),
					highestCriticality(services), own.size(), bySource, withEpss, own.size(),
					ids(own, PocRow::kevAtT), ids(own, PocRow::kevAfterT));
		}
		log.info("Top {} by CVSS (S1):", TOP);
		top(rows, PocRow::cvss).forEach(SourcesPoc::logRow);
		log.info("Top {} by EPSS:", TOP);
		top(rows, PocRow::epss).forEach(SourcesPoc::logRow);
	}

	private static List<String> ids(List<PocRow> rows, java.util.function.Predicate<PocRow> condition) {
		return rows.stream().filter(condition).map(PocRow::cve).toList();
	}

	/** The TOP rows with the highest value; rows without one go last. */
	private static List<PocRow> top(List<PocRow> rows, Function<PocRow, BigDecimal> value) {
		return rows.stream()
				.sorted(Comparator.comparing(value, Comparator.nullsLast(Comparator.reverseOrder())))
				.limit(TOP)
				.toList();
	}

	private static void logRow(PocRow r) {
		log.info("  {} {}  CVSS {} ({})  EPSS {} (p{})  {}", r.component(), r.cve(), r.cvss(), r.cvssSource(),
				r.epss(), r.percentile(), r.kevAtT() ? "KEV at T" : r.kevAfterT() ? "KEV after T" : "");
	}

}
