package es.uclm.tfg.priorizacion.sources.nvd;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.io.InputStream;
import java.math.BigDecimal;
import java.time.Instant;
import java.time.LocalDate;

import org.junit.jupiter.api.Test;

import es.uclm.tfg.priorizacion.vulnerability.AttackVector;
import es.uclm.tfg.priorizacion.vulnerability.Cve;
import es.uclm.tfg.priorizacion.vulnerability.CvssImpact;
import es.uclm.tfg.priorizacion.vulnerability.SsvcExploitation;
import es.uclm.tfg.priorizacion.vulnerability.SsvcTechnicalImpact;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** Maps a "cve" node shaped like NVD's (CVE-2024-38475, trimmed) to a Cve. */
class NvdCveMapperTest {

	private final NvdCveMapper mapper = new NvdCveMapper(new CvssSelector());

	@Test
	void mapsDatesAsUtcEnglishDescriptionAndChosenCvss() {
		Cve cve = mapper.toCve(new JsonMapper().readTree("""
				{"id": "CVE-2024-38475", "published": "2024-07-01T19:15:04.883",
				 "lastModified": "2025-05-02T13:53:20.943", "vulnStatus": "Analyzed",
				 "descriptions": [{"lang": "es", "value": "Escape incorrecto..."},
				                  {"lang": "en", "value": "Improper escaping of output in mod_rewrite..."}],
				 "metrics": {"cvssMetricV31": [
				   {"source": "nvd@nist.gov", "type": "Primary",
				    "cvssData": {"version": "3.1", "baseScore": 9.1,
				                 "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"}}]}}"""));

		assertThat(cve.getId()).isEqualTo("CVE-2024-38475");
		assertThat(cve.getPublished()).isEqualTo(Instant.parse("2024-07-01T19:15:04.883Z"));
		assertThat(cve.getLastModified()).isEqualTo(Instant.parse("2025-05-02T13:53:20.943Z"));
		assertThat(cve.getVulnStatus()).isEqualTo("Analyzed");
		assertThat(cve.getDescription()).startsWith("Improper escaping");
		assertThat(cve.getCvssScore()).isEqualByComparingTo(new BigDecimal("9.1"));
		assertThat(cve.getCvssSource()).isEqualTo("NVD");
	}

	@Test
	void leavesCvssEmptyWhenThereIsNone() {
		Cve cve = mapper.toCve(new JsonMapper().readTree("""
				{"id": "CVE-2007-2768", "published": "2007-05-21T20:30:00.000", "metrics": {}}"""));

		assertThat(cve.getCvssScore()).isNull();
		assertThat(cve.getCvssSource()).isNull();
		assertThat(cve.getLastModified()).isNull();
		assertThat(cve.getConfidentialityImpact()).isNull();
		assertThat(cve.getAttackVector()).isNull();
		assertThat(cve.getSsvcExploitation()).isNull();
		assertThat(cve.getSsvcAutomatable()).isNull();
		assertThat(cve.getSsvcTechnicalImpact()).isNull();
		assertThat(cve.getCisaExploitAdd()).isNull();
	}

	/**
	 * The real NVD record of CVE-2024-3400 (PAN-OS GlobalProtect), downloaded on 5 Dec 2026 and trimmed:
	 * CISA's SSVC points, its KEV date and the impacts of the CVSS 3.1 score NVD gave it.
	 */
	@Test
	void readsTheExploitationDataOfCve20243400() throws IOException {
		JsonNode response;
		try (InputStream in = getClass().getResourceAsStream("/nvd/CVE-2024-3400.json")) {
			response = new JsonMapper().readTree(in);
		}
		Cve cve = mapper.toCve(response.path("vulnerabilities").get(0).path("cve"));

		assertThat(cve.getSsvcExploitation()).isEqualTo(SsvcExploitation.ACTIVE);
		assertThat(cve.getSsvcAutomatable()).isTrue();
		assertThat(cve.getSsvcTechnicalImpact()).isEqualTo(SsvcTechnicalImpact.TOTAL);
		assertThat(cve.getCisaExploitAdd()).isEqualTo(LocalDate.of(2024, 4, 12));
		assertThat(cve.getCvssSource()).isEqualTo("NVD");
		assertThat(cve.getConfidentialityImpact()).isEqualTo(CvssImpact.HIGH);
		assertThat(cve.getIntegrityImpact()).isEqualTo(CvssImpact.HIGH);
		assertThat(cve.getAvailabilityImpact()).isEqualTo(CvssImpact.HIGH);
		assertThat(cve.getAttackVector()).isEqualTo(AttackVector.NETWORK);
		assertThat(cve.getPrivilegesRequired()).isEqualTo(CvssImpact.NONE);
	}

}
