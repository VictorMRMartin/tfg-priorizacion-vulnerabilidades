package es.uclm.tfg.priorizacion.evaluation;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.LocalDate;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import es.uclm.tfg.priorizacion.scenario.ScenarioFile.ComponentEntry;
import es.uclm.tfg.priorizacion.sources.nvd.CvssSelector;
import es.uclm.tfg.priorizacion.sources.nvd.NvdCveMapper;
import es.uclm.tfg.priorizacion.vulnerability.Cve;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

class SourcesPocTest {

	private static final String WINDOWS = "cpe:2.3:o:microsoft:windows_11_24h2:10.0.26100:*:*:*:*:*:x64:*";

	private static final String FIREFOX = "cpe:2.3:a:mozilla:firefox:138:*:*:*:*:*:*:*";

	@Test
	void nvdIsAskedOncePerCpeAndEveryComponentGetsItsCves() {
		List<String> asked = new ArrayList<>();
		Map<String, List<JsonNode>> answers = Map.of(
				WINDOWS, List.of(cve("CVE-2025-0001", "2025-03-11"), cve("CVE-2026-0002", "2026-05-01")),
				FIREFOX, List.of(cve("CVE-2025-0003", "2025-06-24")));
		Map<String, Cve> cves = new LinkedHashMap<>();

		Map<String, List<String>> byComponent = SourcesPoc.findCves(
				List.of(component("C013", WINDOWS), component("C014", FIREFOX), component("C018", WINDOWS)),
				LocalDate.of(2026, 5, 1), cpe -> {
					asked.add(cpe);
					return answers.get(cpe);
				}, new NvdCveMapper(new CvssSelector()), cves);

		assertThat(asked).containsExactly(WINDOWS, FIREFOX);
		assertThat(byComponent).containsExactly(
				Map.entry("C013", List.of("CVE-2025-0001")),
				Map.entry("C014", List.of("CVE-2025-0003")),
				Map.entry("C018", List.of("CVE-2025-0001")));
		assertThat(cves).as("one published on day T does not count").containsOnlyKeys("CVE-2025-0001", "CVE-2025-0003");
	}

	private static ComponentEntry component(String code, String cpe) {
		return new ComponentEntry(code, code, cpe, "-", "test", null, null);
	}

	private static JsonNode cve(String id, String published) {
		return new JsonMapper().readTree("{\"id\": \"" + id + "\", \"published\": \"" + published
				+ "T10:00:00.000\", \"metrics\": {}}");
	}

}
