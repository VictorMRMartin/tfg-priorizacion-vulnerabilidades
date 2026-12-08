package es.uclm.tfg.priorizacion.sources.nvd;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

import es.uclm.tfg.priorizacion.config.AppProperties;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** Client for the NVD CVE API 2.0 and, to build the scenarios, the CPE API 2.0. */
@Component
public class NvdClient {

	private static final Logger log = LoggerFactory.getLogger(NvdClient.class);

	/** The most NVD returns per request. */
	private static final int RESULTS_PER_PAGE = 2000;

	private final AppProperties properties;
	private final JsonMapper jsonMapper;
	private final RestClient restClient;

	/** When the last request to NVD was sent; null before the first one. */
	private Instant lastRequest;

	public NvdClient(AppProperties properties, JsonMapper jsonMapper) {
		this.properties = properties;
		this.jsonMapper = jsonMapper;
		this.restClient = RestClient.builder()
				.baseUrl(properties.nvd().baseUrl())
				.build();
		// Says whether the key was picked up, never the key itself.
		log.info("NVD API key {}: {} s between requests",
				properties.nvd().hasApiKey() ? "set" : "not set", properties.nvd().requestDelay().toMillis() / 1000.0);
	}

	/**
	 * CVEs that NVD marks as affecting this exact CPE.
	 * <ul>
	 * <li>GET {baseUrl}/cves/2.0?cpeName={cpe}&isVulnerable&resultsPerPage=2000&startIndex={n}</li>
	 * <li>Page until startIndex >= totalResults; wait properties.nvd().requestDelay() between requests.</li>
	 * <li>Send the apiKey header only if an API key is set.</li>
	 * <li>Save every raw page under {dataDir}/raw/nvd/ so the run can be repeated offline.</li>
	 * </ul>
	 * @return the "cve" node of every item in "vulnerabilities"
	 */
	public List<JsonNode> findVulnerableCves(String cpeName) {
		List<JsonNode> cves = new ArrayList<>();
		int startIndex = 0;
		int totalResults;
		do {
			waitForTurn();
			String body = fetchPage(cpeName, startIndex);
			saveRawPage(cpeName, startIndex, body);
			Page page = parsePage(body);
			cves.addAll(page.cves());
			totalResults = page.totalResults();
			log.info("NVD {}: {} of {} CVEs", cpeName, cves.size(), totalResults);
			startIndex += RESULTS_PER_PAGE;
		} while (startIndex < totalResults);
		return cves;
	}

	/**
	 * Names in the NVD CPE dictionary that match a partial CPE, e.g. cpe:2.3:a:apache:http_server:2.4.63.
	 * GET {baseUrl}/cpes/2.0?cpeMatchString={match}; deprecated names are left out. The raw answer is saved
	 * under {dataDir}/raw/nvd-cpe/. Used to build the scenarios, not by the strategies.
	 */
	public List<String> findCpeNames(String matchString) {
		waitForTurn();
		AppProperties.Nvd nvd = properties.nvd();
		String body = restClient.get()
				.uri(uri -> uri.path("/cpes/2.0").queryParam("cpeMatchString", matchString).build())
				.headers(headers -> {
					if (nvd.hasApiKey()) {
						headers.set("apiKey", nvd.apiKey());
					}
				})
				.retrieve()
				.body(String.class);
		save("nvd-cpe", matchString.replaceAll("[^A-Za-z0-9._-]", "_") + ".json", body);
		List<String> names = new ArrayList<>();
		for (JsonNode product : jsonMapper.readTree(body).path("products")) {
			JsonNode cpe = product.path("cpe");
			if (!cpe.path("deprecated").asBoolean()) {
				names.add(cpe.path("cpeName").asString());
			}
		}
		log.info("NVD CPE {}: {} names", matchString, names.size());
		return names;
	}

	/**
	 * One page of the NVD CPE dictionary, as the raw JSON text: GET {baseUrl}/cpes/2.0?cpeMatchString={match}
	 * &resultsPerPage={size}&startIndex={n}. NVD allows pages of up to 10000 names. Waits its turn like every
	 * request and retries twice (10 s, 20 s) when NVD fails, as it sometimes does under load. The caller saves it.
	 */
	public String findCpePage(String matchString, int startIndex, int resultsPerPage) {
		AppProperties.Nvd nvd = properties.nvd();
		for (int attempt = 1;; attempt++) {
			waitForTurn();
			try {
				return restClient.get()
						.uri(uri -> uri.path("/cpes/2.0")
								.queryParam("cpeMatchString", matchString)
								.queryParam("resultsPerPage", resultsPerPage)
								.queryParam("startIndex", startIndex)
								.build())
						.headers(headers -> {
							if (nvd.hasApiKey()) {
								headers.set("apiKey", nvd.apiKey());
							}
						})
						.retrieve()
						.body(String.class);
			} catch (RestClientException e) {
				if (attempt == 3) {
					throw e;
				}
				log.warn("NVD CPE {} from {} failed ({}), retrying", matchString, startIndex, e.getMessage());
				sleep(Duration.ofSeconds(10L * attempt));
			}
		}
	}

	/**
	 * NVD allows 5 requests per rolling 30 s without an API key and 50 with one, and asks clients to sleep
	 * several seconds between requests either way. Before every request (next page or next asset) we wait
	 * until requestDelay() has passed since the previous one: app.nvd.delay (6 s) without a key,
	 * app.nvd.delay-with-key (2 s) with one. The first request goes straight away.
	 */
	private void waitForTurn() {
		if (lastRequest != null) {
			Duration sinceLast = Duration.between(lastRequest, Instant.now());
			Duration remaining = properties.nvd().requestDelay().minus(sinceLast);
			if (remaining.isPositive()) {
				sleep(remaining);
			}
		}
		lastRequest = Instant.now();
	}

	private static void sleep(Duration duration) {
		try {
			Thread.sleep(duration.toMillis());
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw new IllegalStateException("Interrupted while waiting for NVD", e);
		}
	}

	/** One page of the CVE API for this CPE, as the raw JSON text NVD sends back. */
	private String fetchPage(String cpeName, int startIndex) {
		AppProperties.Nvd nvd = properties.nvd();
		return restClient.get()
				.uri(uri -> uri.path("/cves/2.0")
						.queryParam("cpeName", cpeName)
						.queryParam("isVulnerable")
						.queryParam("resultsPerPage", RESULTS_PER_PAGE)
						.queryParam("startIndex", startIndex)
						.build())
				.headers(headers -> {
					if (nvd.hasApiKey()) {
						headers.set("apiKey", nvd.apiKey());
					}
				})
				.retrieve()
				.body(String.class);
	}

	/** What we need from one page: how many CVEs there are in total, and the ones in this page. */
	private record Page(int totalResults, List<JsonNode> cves) {
	}

	/**
	 * Reads a page. NVD answers {"totalResults": 12, "vulnerabilities": [{"cve": {...}}, ...], ...};
	 * each "cve" node holds the id, dates, descriptions, metrics (CVSS) and configurations.
	 */
	private Page parsePage(String body) {
		JsonNode root = jsonMapper.readTree(body);
		List<JsonNode> cves = new ArrayList<>();
		for (JsonNode item : root.path("vulnerabilities")) {
			cves.add(item.get("cve"));
		}
		return new Page(root.path("totalResults").asInt(), cves);
	}

	/**
	 * Saves a page as {dataDir}/raw/nvd/{cpe}_{startIndex}.json, so we can look at what NVD sent.
	 * Windows doesn't allow ':' or '*' in file names, so they become '_'.
	 */
	private void saveRawPage(String cpeName, int startIndex, String body) {
		save("nvd", cpeName.replaceAll("[^A-Za-z0-9._-]", "_") + "_" + startIndex + ".json", body);
	}

	private void save(String subfolder, String fileName, String body) {
		Path folder = properties.dataPath().resolve("raw").resolve(subfolder);
		try {
			Files.createDirectories(folder);
			Files.writeString(folder.resolve(fileName), body);
		} catch (IOException e) {
			throw new UncheckedIOException("Could not save the NVD answer " + fileName, e);
		}
	}

}
