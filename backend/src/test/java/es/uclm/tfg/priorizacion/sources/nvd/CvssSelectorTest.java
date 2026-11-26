package es.uclm.tfg.priorizacion.sources.nvd;

import static org.assertj.core.api.Assertions.assertThat;

import java.math.BigDecimal;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The choice rule of CvssSelector, on hand-made CVEs shaped like NVD's. Each case copies a situation
 * seen in the real responses for Apache 2.4.58 and OpenSSH 9.6 (Nov 2026). No network, no Spring.
 */
class CvssSelectorTest {

	private static final String CNA_EMAIL = "secalert@redhat.com";
	private static final String CNA_UUID = "0b0ca135-0b70-47e7-9f44-1890c2a1c46c";

	private final CvssSelector selector = new CvssSelector();
	private final JsonMapper jsonMapper = new JsonMapper();

	@Test
	void nvdWinsOverCisaAdp() {
		// like CVE-2024-38474: NVD 9.8, CISA-ADP 8.1
		JsonNode cve = cve(v31(CvssSelector.NVD, "Primary", "9.8"), v31(CvssSelector.CISA_ADP, "Secondary", "8.1"));

		assertScore(selector.select(cve), "9.8", "NVD");
	}

	@Test
	void nvdWinsOverCnaEvenWhenListedAfterIt() {
		// like CVE-2026-35414: the CNA's 4.2 comes first in the list, NVD's 8.1 second
		JsonNode cve = cve(v31(CNA_EMAIL, "Secondary", "4.2"), v31(CvssSelector.NVD, "Primary", "8.1"));

		assertScore(selector.select(cve), "8.1", "NVD");
	}

	@Test
	void cnaSigningWithUuidWinsOverCisaAdp() {
		// like CVE-2026-35385 without NVD: a CNA may also sign with a UUID
		JsonNode cve = cve(v31(CvssSelector.CISA_ADP, "Secondary", "7.5"), v31(CNA_UUID, "Secondary", "6.1"));

		assertScore(selector.select(cve), "6.1", "CNA");
	}

	@Test
	void cisaAdpWhenItIsTheOnlyOne() {
		// like most Apache CVEs: Apache publishes no CVSS, only CISA-ADP scores them
		JsonNode cve = cve(v31(CvssSelector.CISA_ADP, "Secondary", "7.5"));

		assertScore(selector.select(cve), "7.5", "CISA-ADP");
	}

	@Test
	void emptyWithoutCvss31() {
		// like CVE-2007-2768: only a CVSS 2.0 score
		JsonNode cve = json("""
				{"id": "CVE-TEST", "metrics": {"cvssMetricV2": [
				  {"source": "nvd@nist.gov", "type": "Primary", "cvssData": {"version": "2.0", "baseScore": 4.3}}
				]}}""");

		assertThat(selector.select(cve)).isEmpty();
	}

	@Test
	void emptyWithoutMetrics() {
		assertThat(selector.select(json("{\"id\": \"CVE-TEST\"}"))).isEmpty();
	}

	@Test
	void keepsVersionAndVector() {
		JsonNode cve = cve(v31(CvssSelector.NVD, "Primary", "9.8"));

		CvssScore score = selector.select(cve).orElseThrow();
		assertThat(score.version()).isEqualTo("3.1");
		assertThat(score.vector()).isEqualTo("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H");
	}

	// --- helpers: build CVEs with the same shape as the NVD API 2.0 ---

	private JsonNode cve(String... metricsV31) {
		return json("{\"id\": \"CVE-TEST\", \"metrics\": {\"cvssMetricV31\": [" + String.join(",", metricsV31) + "]}}");
	}

	private static String v31(String source, String type, String baseScore) {
		return """
				{"source": "%s", "type": "%s", "cvssData": {"version": "3.1",
				 "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "baseScore": %s}}"""
				.formatted(source, type, baseScore);
	}

	private JsonNode json(String text) {
		return jsonMapper.readTree(text);
	}

	private static void assertScore(Optional<CvssScore> result, String expectedScore, String expectedSource) {
		assertThat(result).isPresent();
		assertThat(result.get().baseScore()).isEqualByComparingTo(new BigDecimal(expectedScore));
		assertThat(result.get().source()).isEqualTo(expectedSource);
	}

}
