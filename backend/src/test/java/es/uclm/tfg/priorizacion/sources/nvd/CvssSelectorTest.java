package es.uclm.tfg.priorizacion.sources.nvd;

import static org.assertj.core.api.Assertions.assertThat;

import java.math.BigDecimal;
import java.util.Optional;

import org.junit.jupiter.api.Test;

import es.uclm.tfg.priorizacion.vulnerability.AttackVector;
import es.uclm.tfg.priorizacion.vulnerability.CvssImpact;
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

	@Test
	void keepsImpactsAttackVectorAndPrivilegesOfTheChosenScore() {
		// the CISA-ADP score says something else: the fields must come from the chosen one (NVD)
		JsonNode cve = cve(v31(CvssSelector.CISA_ADP, "Secondary", "5.5", "LOCAL", "LOW", "NONE", "NONE", "HIGH"),
				v31(CvssSelector.NVD, "Primary", "8.1", "NETWORK", "NONE", "HIGH", "LOW", "NONE"));

		CvssScore score = selector.select(cve).orElseThrow();
		assertThat(score.attackVector()).isEqualTo(AttackVector.NETWORK);
		assertThat(score.privilegesRequired()).isEqualTo(CvssImpact.NONE);
		assertThat(score.confidentiality()).isEqualTo(CvssImpact.HIGH);
		assertThat(score.integrity()).isEqualTo(CvssImpact.LOW);
		assertThat(score.availability()).isEqualTo(CvssImpact.NONE);
	}

	@Test
	void cvss31WinsOverCvss40() {
		JsonNode cve = json("{\"id\": \"CVE-TEST\", \"metrics\": {\"cvssMetricV40\": [" + v40(CNA_EMAIL, "9.3") + "],"
				+ " \"cvssMetricV31\": [" + v31(CNA_EMAIL, "Secondary", "9.8") + "]}}");

		assertThat(selector.select(cve).orElseThrow().version()).isEqualTo("3.1");
	}

	@Test
	void usesCvss40WhenThereIsNo31() {
		// a CNA that scores only with CVSS 4.0, and no NVD analysis yet
		JsonNode cve = json("{\"id\": \"CVE-TEST\", \"metrics\": {\"cvssMetricV40\": [" + v40(CNA_EMAIL, "9.3") + "]}}");

		CvssScore score = selector.select(cve).orElseThrow();
		assertScore(Optional.of(score), "9.3", "CNA");
		assertThat(score.version()).isEqualTo("4.0");
		assertThat(score.attackVector()).isEqualTo(AttackVector.ADJACENT);
		assertThat(score.privilegesRequired()).isEqualTo(CvssImpact.LOW);
		assertThat(score.confidentiality()).isEqualTo(CvssImpact.HIGH);
		assertThat(score.integrity()).isEqualTo(CvssImpact.LOW);
		assertThat(score.availability()).isEqualTo(CvssImpact.NONE);
	}

	@Test
	void usesCvss30WhenItIsTheOnlyOne() {
		// like the CVEs NVD analysed between 2016 and 2019: CVSS 3.0, where "adjacent" is ADJACENT_NETWORK
		JsonNode cve = json("""
				{"id": "CVE-TEST", "metrics": {"cvssMetricV30": [
				  {"source": "nvd@nist.gov", "type": "Primary", "cvssData": {"version": "3.0", "baseScore": 6.5,
				   "vectorString": "CVSS:3.0/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "attackVector": "ADJACENT_NETWORK",
				   "privilegesRequired": "NONE", "confidentialityImpact": "HIGH", "integrityImpact": "NONE",
				   "availabilityImpact": "NONE"}}]}}""");

		CvssScore score = selector.select(cve).orElseThrow();
		assertScore(Optional.of(score), "6.5", "NVD");
		assertThat(score.version()).isEqualTo("3.0");
		assertThat(score.attackVector()).isEqualTo(AttackVector.ADJACENT);
	}

	// --- helpers: build CVEs with the same shape as the NVD API 2.0 ---

	private JsonNode cve(String... metricsV31) {
		return json("{\"id\": \"CVE-TEST\", \"metrics\": {\"cvssMetricV31\": [" + String.join(",", metricsV31) + "]}}");
	}

	private static String v31(String source, String type, String baseScore) {
		return v31(source, type, baseScore, "NETWORK", "NONE", "HIGH", "HIGH", "HIGH");
	}

	private static String v31(String source, String type, String baseScore, String attackVector,
			String privilegesRequired, String confidentiality, String integrity, String availability) {
		return """
				{"source": "%s", "type": "%s", "cvssData": {"version": "3.1",
				 "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "baseScore": %s,
				 "attackVector": "%s", "privilegesRequired": "%s", "confidentialityImpact": "%s",
				 "integrityImpact": "%s", "availabilityImpact": "%s"}}"""
				.formatted(source, type, baseScore, attackVector, privilegesRequired, confidentiality, integrity,
						availability);
	}

	/** CVSS 4.0 names the impacts on the vulnerable system vulnConfidentialityImpact... */
	private static String v40(String source, String baseScore) {
		return """
				{"source": "%s", "type": "Secondary", "cvssData": {"version": "4.0", "baseScore": %s,
				 "vectorString": "CVSS:4.0/AV:A/AC:L/AT:N/PR:L/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N",
				 "attackVector": "ADJACENT", "privilegesRequired": "LOW", "vulnConfidentialityImpact": "HIGH",
				 "vulnIntegrityImpact": "LOW", "vulnAvailabilityImpact": "NONE"}}"""
				.formatted(source, baseScore);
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
