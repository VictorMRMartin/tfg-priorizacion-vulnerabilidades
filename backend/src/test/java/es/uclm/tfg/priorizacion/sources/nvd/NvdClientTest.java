package es.uclm.tfg.priorizacion.sources.nvd;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.LocalDate;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import es.uclm.tfg.priorizacion.config.AppProperties;
import tools.jackson.databind.json.JsonMapper;

/**
 * The answers saved for the snapshot day are reused. NVD's address points to a closed port, so any request that
 * reaches the network fails.
 */
class NvdClientTest {

	private static final String WINDOWS = "cpe:2.3:o:microsoft:windows_11_24h2:10.0.26100:*:*:*:*:*:x64:*";

	@TempDir
	Path data;

	@Test
	void cvesSavedThatDayAreReadFromDisk() throws IOException {
		save("nvd", fileName(WINDOWS) + "_0.json", """
				{"totalResults": 1, "vulnerabilities": [{"cve": {"id": "CVE-2025-0001"}}]}""");

		assertThat(client().findVulnerableCves(WINDOWS)).singleElement()
				.satisfies(cve -> assertThat(cve.path("id").asString()).isEqualTo("CVE-2025-0001"));
	}

	@Test
	void dictionaryAnswersSavedThatDayAreReadFromDisk() throws IOException {
		save("nvd-cpe", fileName("cpe:2.3:a:apache:http_server:2.4.63") + ".json", """
				{"products": [{"cpe": {"cpeName": "cpe:2.3:a:apache:http_server:2.4.63:*:*:*:*:*:*:*", "deprecated": false}},
				              {"cpe": {"cpeName": "cpe:2.3:a:apache:http_server:2.4.63:rc1:*:*:*:*:*:*", "deprecated": true}}]}""");

		assertThat(client().findCpeNames("cpe:2.3:a:apache:http_server:2.4.63"))
				.containsExactly("cpe:2.3:a:apache:http_server:2.4.63:*:*:*:*:*:*:*");
	}

	@Test
	void whatIsNotSavedThatDayIsAskedToNvd() throws IOException {
		String firefox = "cpe:2.3:a:mozilla:firefox:138:*:*:*:*:*:*:*";
		save("nvd", fileName(firefox) + "_0.json", "{\"totalResults\": 0, \"vulnerabilities\": []}");

		assertThat(client().findVulnerableCves(firefox)).isEmpty();
		assertThatThrownBy(() -> client().findVulnerableCves(WINDOWS)).as("another CPE goes to NVD")
				.isInstanceOf(RuntimeException.class);
		assertThatThrownBy(() -> client(LocalDate.of(2026, 12, 8)).findVulnerableCves(firefox))
				.as("another day goes to NVD").isInstanceOf(RuntimeException.class);
	}

	private NvdClient client() {
		return client(LocalDate.of(2026, 12, 7));
	}

	private NvdClient client(LocalDate snapshot) {
		AppProperties.Nvd nvd = new AppProperties.Nvd("http://localhost:9/rest/json", "", Duration.ZERO, Duration.ZERO,
				snapshot);
		return new NvdClient(new AppProperties(data.toString(), null, nvd, null, null, null), new JsonMapper());
	}

	private static String fileName(String cpe) {
		return cpe.replaceAll("[^A-Za-z0-9._-]", "_");
	}

	private void save(String subfolder, String fileName, String body) throws IOException {
		Path folder = data.resolve("raw").resolve(subfolder).resolve("2026-12-07");
		Files.createDirectories(folder);
		Files.writeString(folder.resolve(fileName), body);
	}

}
