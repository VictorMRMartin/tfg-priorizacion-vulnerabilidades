package es.uclm.tfg.priorizacion.evaluation;

import java.math.BigDecimal;
import java.nio.file.Path;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.Function;
import java.util.stream.Collectors;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import es.uclm.tfg.priorizacion.config.AppProperties;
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
 * <li>read escenario.json (T and the assets with their CPE);</li>
 * <li>for each asset, NvdClient.findVulnerableCves(cpe), keep CVEs published before T,
 * CvssSelector picks the score;</li>
 * <li>EPSS of day T for those CVEs;</li>
 * <li>KEV: in the catalog at T (dateAdded &lt;= T) and added after T;</li>
 * <li>save scenario, assets, CVEs, EPSS, KEV and findings in PostgreSQL;</li>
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

	public void run(Path scenarioFile) {
		// 1. Read the scenario
		ScenarioFile scenario = jsonMapper.readValue(scenarioFile.toFile(), ScenarioFile.class);
		LocalDate t = scenario.referenceDate();
		log.info("Scenario '{}' ({}), T = {}, {} assets, from {}", scenario.name(), scenario.code(), t,
				scenario.assets().size(), scenarioFile.toAbsolutePath().normalize());

		// 2. NVD: CVEs of each asset's CPE, keeping those already published at T (00:00 UTC)
		Instant startOfT = t.atStartOfDay(ZoneOffset.UTC).toInstant();
		Map<String, Cve> cves = new LinkedHashMap<>();
		Map<String, List<String>> cveIdsByAsset = new LinkedHashMap<>();
		for (ScenarioFile.AssetEntry asset : scenario.assets()) {
			List<JsonNode> all = nvdClient.findVulnerableCves(asset.cpe());
			List<String> ids = new ArrayList<>();
			for (JsonNode node : all) {
				Cve cve = cveMapper.toCve(node);
				if (cve.getPublished().isBefore(startOfT)) {
					cves.putIfAbsent(cve.getId(), cve);
					ids.add(cve.getId());
				}
			}
			cveIdsByAsset.put(asset.code(), ids);
			log.info("{}: {} CVEs in NVD, {} published before T", asset.code(), all.size(), ids.size());
		}

		// 3. EPSS of day T, only for our CVEs
		Map<String, EpssScore> epssByCve = epssReader.read(epssReader.download(t), cves::containsKey).stream()
				.collect(Collectors.toMap(score -> score.getId().cveId(), Function.identity()));

		// 4. KEV: today's catalog; dateAdded says whether each entry was there at T
		List<KevEntry> kev = kevReader.read(kevReader.download());
		Map<String, KevEntry> kevByCve = kev.stream()
				.collect(Collectors.toMap(KevEntry::getCveId, Function.identity(), (first, second) -> first));

		// 5. Save everything in PostgreSQL
		store.save(scenario, cves.values(), cveIdsByAsset, kev, List.copyOf(epssByCve.values()));

		// 6. One row per finding -> CSV + summary
		List<PocRow> rows = new ArrayList<>();
		for (ScenarioFile.AssetEntry asset : scenario.assets()) {
			for (String cveId : cveIdsByAsset.get(asset.code())) {
				rows.add(row(asset, cves.get(cveId), epssByCve.get(cveId), kevByCve.get(cveId), t));
			}
		}
		Path csv = properties.dataPath().resolve("out").resolve(scenario.code() + ".csv");
		PocCsv.write(csv, rows);
		log.info("Wrote {} rows to {}", rows.size(), csv.toAbsolutePath().normalize());

		printSummary(scenario, rows);
	}

	private static PocRow row(ScenarioFile.AssetEntry asset, Cve cve, EpssScore epss, KevEntry kev, LocalDate t) {
		return new PocRow(asset.code(), asset.businessFunction(), asset.exposure(), asset.criticality(),
				cve.getId(), LocalDate.ofInstant(cve.getPublished(), ZoneOffset.UTC),
				cve.getCvssScore(), cve.getCvssVersion(), cve.getCvssSource(),
				epss == null ? null : epss.getEpss(), epss == null ? null : epss.getPercentile(),
				kev == null ? null : kev.getDateAdded(), t);
	}

	private static void printSummary(ScenarioFile scenario, List<PocRow> rows) {
		log.info("===== Summary: '{}', T = {} =====", scenario.name(), scenario.referenceDate());
		for (ScenarioFile.AssetEntry asset : scenario.assets()) {
			List<PocRow> own = rows.stream().filter(r -> r.asset().equals(asset.code())).toList();
			Map<String, Long> bySource = own.stream().collect(Collectors.groupingBy(
					r -> r.cvssSource() == null ? "none" : r.cvssSource(), TreeMap::new, Collectors.counting()));
			long withEpss = own.stream().filter(r -> r.epss() != null).count();
			log.info("{} {} [{}, criticality {}]: {} CVEs | CVSS source {} | EPSS {}/{} | KEV at T {} | KEV after T {}",
					asset.code(), asset.businessFunction(), asset.exposure(), asset.criticality(), own.size(),
					bySource, withEpss, own.size(), ids(own, PocRow::kevAtT), ids(own, PocRow::kevAfterT));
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
		log.info("  {} {}  CVSS {} ({})  EPSS {} (p{})  {}", r.asset(), r.cve(), r.cvss(), r.cvssSource(),
				r.epss(), r.percentile(), r.kevAtT() ? "KEV at T" : r.kevAfterT() ? "KEV after T" : "");
	}

}
