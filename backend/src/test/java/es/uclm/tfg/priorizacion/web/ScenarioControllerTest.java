package es.uclm.tfg.priorizacion.web;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;

import es.uclm.tfg.priorizacion.scenario.ScenarioExamples;
import es.uclm.tfg.priorizacion.scenario.ScenarioRepository;

/**
 * S1-6 acceptance: an API to read the services and components of a scenario and to change the valuation of a
 * service. Runs against the local PostgreSQL; each test is rolled back at the end.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Transactional
class ScenarioControllerTest {

	private static final String CODE = ScenarioExamples.CODE;

	@Autowired
	private MockMvc mvc;

	@Autowired
	private ScenarioRepository scenarioRepository;

	@BeforeEach
	void saveTheExample() {
		scenarioRepository.saveAndFlush(ScenarioExamples.layered());
	}

	@Test
	void listsTheServicesWithTheirValuationAndEveryLayerTheyDependOn() throws Exception {
		mvc.perform(get("/api/scenarios/{code}/services", CODE))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.length()").value(2))
				.andExpect(jsonPath("$[0].code").value("S01"))
				.andExpect(jsonPath("$[0].name").value("Web corporativa"))
				.andExpect(jsonPath("$[0].confidentiality").value("MEDIUM"))
				.andExpect(jsonPath("$[0].integrity").value("HIGH"))
				.andExpect(jsonPath("$[0].availability").value("HIGH"))
				.andExpect(jsonPath("$[0].exposure").value("DMZ"))
				.andExpect(jsonPath("$[0].criticality").value("HIGH"))
				.andExpect(jsonPath("$[0].components.length()").value(1))
				.andExpect(jsonPath("$[0].components[0]").value("C04"))
				.andExpect(jsonPath("$[0].layers.length()").value(4))
				.andExpect(jsonPath("$[0].layers[3]").value("C01"));
	}

	@Test
	void listsTheComponentsWithTheirTypeAndWhatTheyRunOn() throws Exception {
		mvc.perform(get("/api/scenarios/{code}/components", CODE))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.length()").value(5))
				.andExpect(jsonPath("$[0].code").value("C01"))
				.andExpect(jsonPath("$[0].type").value("HARDWARE"))
				.andExpect(jsonPath("$[0].runsOn").doesNotExist())
				.andExpect(jsonPath("$[3].code").value("C04"))
				.andExpect(jsonPath("$[3].name").value("Apache HTTP Server"))
				.andExpect(jsonPath("$[3].type").value("APPLICATION"))
				.andExpect(jsonPath("$[3].cpe").value("cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*"))
				.andExpect(jsonPath("$[3].runsOn").value("C03"));
	}

	@Test
	void changesTheValuationOfAService() throws Exception {
		mvc.perform(put("/api/scenarios/{code}/services/{service}/valuation", CODE, "S01")
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{"confidentiality": "VERY_HIGH", "integrity": "LOW", "availability": "LOW",
						 "exposure": "LAN"}
						"""))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.code").value("S01"))
				.andExpect(jsonPath("$.confidentiality").value("VERY_HIGH"))
				.andExpect(jsonPath("$.exposure").value("LAN"))
				.andExpect(jsonPath("$.criticality").value("CRITICAL"));

		mvc.perform(get("/api/scenarios/{code}/services", CODE))
				.andExpect(jsonPath("$[0].confidentiality").value("VERY_HIGH"))
				.andExpect(jsonPath("$[0].integrity").value("LOW"))
				.andExpect(jsonPath("$[0].exposure").value("LAN"));
	}

	@Test
	void aValuationWithoutEveryDimensionIsRejected() throws Exception {
		mvc.perform(put("/api/scenarios/{code}/services/{service}/valuation", CODE, "S01")
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{"confidentiality": "HIGH", "exposure": "LAN"}
						"""))
				.andExpect(status().isBadRequest());
	}

	/** The sprint 0 page keeps working: each component shows the services its CVEs reach. */
	@Test
	void theSprint0AssetsPageShowsEachComponentWithTheServicesItReaches() throws Exception {
		String firmware = "$[?(@.scenario == '" + CODE + "' && @.code == 'C02')]";
		mvc.perform(get("/api/assets"))
				.andExpect(status().isOk())
				.andExpect(jsonPath(firmware + ".businessFunction").value("Web corporativa; Acceso remoto"))
				.andExpect(jsonPath(firmware + ".product").value("poweredge_r240_firmware"))
				.andExpect(jsonPath(firmware + ".exposure").value("DMZ"))
				.andExpect(jsonPath(firmware + ".criticality").value("HIGH"));
	}

	@Test
	void anUnknownScenarioOrServiceIsNotFound() throws Exception {
		mvc.perform(get("/api/scenarios/{code}/services", "no-such-scenario"))
				.andExpect(status().isNotFound());
		mvc.perform(put("/api/scenarios/{code}/services/{service}/valuation", CODE, "S99")
				.contentType(MediaType.APPLICATION_JSON)
				.content("""
						{"confidentiality": "HIGH", "integrity": "HIGH", "availability": "HIGH", "exposure": "LAN"}
						"""))
				.andExpect(status().isNotFound());
	}

}
