package es.uclm.tfg.priorizacion.web;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.math.BigDecimal;
import java.time.Instant;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;

import es.uclm.tfg.priorizacion.control.ControlCoverageRepository;
import es.uclm.tfg.priorizacion.control.ControlExamples;
import es.uclm.tfg.priorizacion.scenario.Scenario;
import es.uclm.tfg.priorizacion.scenario.ScenarioExamples;
import es.uclm.tfg.priorizacion.scenario.ScenarioRepository;
import es.uclm.tfg.priorizacion.vulnerability.Cve;
import es.uclm.tfg.priorizacion.vulnerability.CveRepository;
import es.uclm.tfg.priorizacion.vulnerability.Finding;
import es.uclm.tfg.priorizacion.vulnerability.FindingRepository;

/**
 * S1-7 acceptance: the control x threat matrix, the coverage of each control in each service and the two modes of
 * 8.8. The example has a critical CVE open in Ubuntu, under both services, and the corporate web declares 8.8 at
 * 60 %, 8.22 at 50 % and a WAF at 100 %. Runs against the local PostgreSQL; each test is rolled back at the end.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Transactional
class ControlControllerTest {

	private static final String CODE = ScenarioExamples.CODE;

	@Autowired
	private MockMvc mvc;

	@Autowired
	private ScenarioRepository scenarioRepository;

	@Autowired
	private CveRepository cveRepository;

	@Autowired
	private FindingRepository findingRepository;

	@Autowired
	private ControlCoverageRepository coverageRepository;

	@BeforeEach
	void saveTheExampleWithACriticalCveInUbuntu() {
		Scenario scenario = scenarioRepository.saveAndFlush(ScenarioExamples.layered());
		ControlExamples.declareWeb(scenario.getServices().getFirst(), coverageRepository);
		Cve critical = new Cve("CVE-2099-0007", Instant.parse("2024-01-01T00:00:00Z"));
		critical.setCvss(new BigDecimal("9.8"), "3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "nvd@nist.gov");
		cveRepository.saveAndFlush(critical);
		findingRepository.saveAndFlush(new Finding(scenario.getComponents().get(2), critical));
	}

	/** Acceptance criterion: the control x threat matrix for the threats of the MVP. */
	@Test
	void theMatrixSaysWhichThreatsEachControlSlowsDown() throws Exception {
		mvc.perform(get("/api/controls"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.length()").value(4))
				.andExpect(jsonPath("$[0].code").value("8.8"))
				.andExpect(jsonPath("$[0].threats.length()").value(4))
				.andExpect(jsonPath("$[1].code").value("8.22"))
				.andExpect(jsonPath("$[1].threats.length()").value(1))
				.andExpect(jsonPath("$[1].threats[0].code").value("A.11"))
				.andExpect(jsonPath("$[2].code").value("8.5"))
				.andExpect(jsonPath("$[3].code").value("WAF"))
				.andExpect(jsonPath("$[3].onlyWhen").value("Solo en aplicaciones web"));
	}

	/** Acceptance criterion: calculated from the open CVEs, 8.8 is shown and does not lower the risk. */
	@Test
	void byDefault88IsCalculatedFromTheOpenCvesAndDoesNotLowerTheRisk() throws Exception {
		mvc.perform(get("/api/scenarios/{code}/controls", CODE))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.length()").value(2))
				.andExpect(jsonPath("$[0].service").value("S01"))
				.andExpect(jsonPath("$[0].mode").value("CALCULATED"))
				.andExpect(jsonPath("$[0].controls[0].control").value("VULNERABILITY_MANAGEMENT"))
				.andExpect(jsonPath("$[0].controls[0].declared").value(60))
				.andExpect(jsonPath("$[0].controls[0].calculated").value(75))
				.andExpect(jsonPath("$[0].controls[0].effective").value(0))
				.andExpect(jsonPath("$[0].controls[1].effective").value(50))
				.andExpect(jsonPath("$[0].controls[3].effective").value(100))
				.andExpect(jsonPath("$[0].controls[1].calculated").doesNotExist())
				// OpenSSH also runs on Ubuntu
				.andExpect(jsonPath("$[1].controls[0].calculated").value(75));
	}

	/** Acceptance criterion: declared, 8.8 lowers the risk like the other controls. */
	@Test
	void inDeclaredMode88LowersTheRiskAsDeclared() throws Exception {
		mvc.perform(get("/api/scenarios/{code}/controls", CODE).param("mode", "DECLARED"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$[0].mode").value("DECLARED"))
				.andExpect(jsonPath("$[0].controls[0].effective").value(60));
	}

	/** Acceptance criterion: coverage from 0 to 100 % of 8.22, 8.5 and WAF in each service. */
	@Test
	void changesTheCoverageOfSomeControlsAndKeepsTheOthers() throws Exception {
		mvc.perform(put("/api/scenarios/{code}/services/{service}/controls", CODE, "S01")
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{"SECURE_AUTHENTICATION": 100, "NETWORK_SEGREGATION": 0}
						"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.service").value("S01"))
				.andExpect(jsonPath("$.controls[1].declared").value(0))
				.andExpect(jsonPath("$.controls[2].declared").value(100))
				.andExpect(jsonPath("$.controls[3].declared").value(100));

		mvc.perform(get("/api/scenarios/{code}/controls", CODE))
				.andExpect(jsonPath("$[0].controls[2].effective").value(100))
				.andExpect(jsonPath("$[1].controls[2].declared").value(0));
	}

	@Test
	void aCoverageOutside0To100OrAnUnknownControlIsRejected() throws Exception {
		mvc.perform(put("/api/scenarios/{code}/services/{service}/controls", CODE, "S01")
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{"SECURE_AUTHENTICATION": 150}
						"""))
				.andExpect(status().isBadRequest());
		mvc.perform(put("/api/scenarios/{code}/services/{service}/controls", CODE, "S01")
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{"FIREWALL": 50}
						"""))
				.andExpect(status().isBadRequest());
	}

	@Test
	void anUnknownScenarioOrServiceIsNotFound() throws Exception {
		mvc.perform(get("/api/scenarios/{code}/controls", "no-such-scenario"))
				.andExpect(status().isNotFound());
		mvc.perform(put("/api/scenarios/{code}/services/{service}/controls", CODE, "S99")
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{"WEB_APPLICATION_FIREWALL": 50}
						"""))
				.andExpect(status().isNotFound());
	}

	/** The WAF only counts in web applications, so the components say which ones are. */
	@Test
	void theComponentsSayWhichOnesAreWebApplications() throws Exception {
		mvc.perform(get("/api/scenarios/{code}/components", CODE))
				.andExpect(jsonPath("$[3].code").value("C04"))
				.andExpect(jsonPath("$[3].webApplication").value(true))
				.andExpect(jsonPath("$[4].webApplication").value(false));
	}

}
