package es.uclm.tfg.priorizacion.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.allOf;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsInRelativeOrder;
import static org.hamcrest.Matchers.endsWith;
import static org.hamcrest.Matchers.startsWith;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Instant;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;

import es.uclm.tfg.priorizacion.evaluation.CatalogLoads;
import es.uclm.tfg.priorizacion.evaluation.CatalogLoads.State;
import es.uclm.tfg.priorizacion.evaluation.LoadStep;
import es.uclm.tfg.priorizacion.scenario.Exposure;
import es.uclm.tfg.priorizacion.scenario.MageritLevel;
import es.uclm.tfg.priorizacion.scenario.ScenarioExamples;
import es.uclm.tfg.priorizacion.scenario.ScenarioFile;
import es.uclm.tfg.priorizacion.scenario.ScenarioFile.ComponentEntry;
import es.uclm.tfg.priorizacion.scenario.ScenarioFile.ServiceEntry;
import es.uclm.tfg.priorizacion.scenario.ScenarioRepository;
import es.uclm.tfg.priorizacion.scenario.generator.CatalogGenerator;

/**
 * S2-1: the API of the page «Generar catálogo». The profiles are the real ones of scenarios/perfiles/; the
 * generated catalogue is a small one written here (the asset base lives in data/, which is not in the repository)
 * and the loads are not started (they would ask NVD). Runs against the local PostgreSQL; each test is rolled back.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Transactional
class CatalogGenerationControllerTest {

	private static final String NEW_CODE = "test-s2-1-preview";

	@Autowired
	private MockMvc mvc;

	@Autowired
	private ScenarioRepository scenarioRepository;

	@MockitoSpyBean
	private CatalogGenerator generator;

	@MockitoBean
	private CatalogLoads loads;

	/**
	 * The three profiles of the repository, in their order. The profiles saved from the editor (S2-4) go to the same
	 * folder, so others may sit between them.
	 */
	@Test
	void theProfilesFromTheSmallestToTheLargest() throws Exception {
		mvc.perform(get("/api/profiles"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$[*].code").value(containsInRelativeOrder("pequena", "mediana", "grande")))
				.andExpect(jsonPath("$[*].devices").value(containsInRelativeOrder(22, 84, 308)))
				.andExpect(jsonPath("$[?(@.code == 'pequena')].seed").value(contains(42)))
				.andExpect(jsonPath("$[?(@.code == 'pequena')].referenceDate").value(contains("2026-05-01")))
				.andExpect(jsonPath("$[?(@.code == 'pequena')].summary")
						.value(contains(allOf(startsWith("Perfil de una empresa pequeña"), endsWith("sin suponer su negocio")))))
				.andExpect(jsonPath("$[?(@.code == 'grande')].groups[5].label").value(contains("Puesto")))
				.andExpect(jsonPath("$[?(@.code == 'grande')].groups[5].count").value(contains(300)));
	}

	/** Acceptance criterion: before saving, the devices that come out, with their layers and CPE. */
	@Test
	void thePreviewShowsEachDeviceWithItsLayersAndSavesNothing() throws Exception {
		// A code no real catalogue has, whatever the local database holds
		doReturn(catalogue(NEW_CODE)).when(generator).catalogue("pequena", 7L, null);

		mvc.perform(post("/api/profiles/{p}/preview", "pequena").contentType(MediaType.APPLICATION_JSON)
				.content("{\"seed\": 7}"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.profile").value("pequena"))
				.andExpect(jsonPath("$.code").value(NEW_CODE))
				.andExpect(jsonPath("$.seed").value(7))
				.andExpect(jsonPath("$.exists").value(false))
				.andExpect(jsonPath("$.components").value(4))
				.andExpect(jsonPath("$.devices.length()").value(1))
				.andExpect(jsonPath("$.devices[0].label").value("Puesto 01"))
				.andExpect(jsonPath("$.devices[0].layers[*].type")
						.value(contains("HARDWARE", "OS_FIRMWARE", "OS_FIRMWARE", "APPLICATION")))
				.andExpect(jsonPath("$.devices[0].layers[0].name").value("Dell Latitude 5420"))
				.andExpect(jsonPath("$.devices[0].layers[1].name").value("firmware de Latitude 5420"))
				.andExpect(jsonPath("$.devices[0].layers[1].runsOn").value("C0001"))
				.andExpect(jsonPath("$.devices[0].layers[3].cpe").value("cpe:2.3:a:mozilla:firefox:149.0.2:*:*:*:*:*:*:*"))
				.andExpect(jsonPath("$.services[0].name").value("Puestos de trabajo"))
				.andExpect(jsonPath("$.services[0].components").value(1));
		assertThat(scenarioRepository.findByCode(NEW_CODE)).isEmpty();
	}

	@Test
	void thePreviewWarnsWhenSavingWouldReplaceALoadedCatalogue() throws Exception {
		scenarioRepository.saveAndFlush(ScenarioExamples.layered());
		doReturn(catalogue(NEW_CODE)).when(generator).catalogue("pequena", null, null);

		mvc.perform(post("/api/profiles/{p}/preview", "pequena"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.exists").value(false));
		mvc.perform(post("/api/profiles/{p}/preview", "pequena").contentType(MediaType.APPLICATION_JSON)
				.content("{\"code\": \"" + ScenarioExamples.CODE + "\"}"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.code").value(ScenarioExamples.CODE))
				.andExpect(jsonPath("$.exists").value(true));
	}

	@Test
	void aCodeThatIsNotAFolderOfScenariosIsRefusedBeforeLoading() throws Exception {
		for (String body : List.of("{\"code\": \"../perfiles\"}", "{\"code\": \"Pyme Grande\"}",
				"{\"code\": \"perfiles\"}")) {
			mvc.perform(post("/api/profiles/{p}/load", "pequena").contentType(MediaType.APPLICATION_JSON).content(body))
					.andExpect(status().isBadRequest());
		}
		verifyNoInteractions(loads);
	}

	@Test
	void anUnknownProfileOrADayWithoutEpssIsRefused() throws Exception {
		mvc.perform(post("/api/profiles/{p}/preview", "no-such-profile")).andExpect(status().isNotFound());
		mvc.perform(post("/api/profiles/{p}/load", "no-such-profile")).andExpect(status().isNotFound());
		mvc.perform(post("/api/profiles/{p}/preview", "pequena").contentType(MediaType.APPLICATION_JSON)
				.content("{\"referenceDate\": \"2020-01-01\"}"))
				.andExpect(status().isBadRequest());
		mvc.perform(post("/api/profiles/{p}/load", "pequena").contentType(MediaType.APPLICATION_JSON)
				.content("{\"referenceDate\": \"" + LocalDate.now().plusDays(1) + "\"}"))
				.andExpect(status().isBadRequest());
	}

	/** Acceptance criterion: the load runs in the background and the page can ask where it is. */
	@Test
	void loadingAnswersAtOnceAndOnlyOneRunsAtATime() throws Exception {
		CatalogLoads.Status running = new CatalogLoads.Status(1, "pequena", 7L, null, State.RUNNING, LoadStep.NVD, 40,
				114, "pequena-s7", null, null, null, null, Instant.now(), null);
		when(loads.start(new CatalogLoads.Request("pequena", 7L, null, "mi-pyme"))).thenReturn(running);
		when(loads.start(new CatalogLoads.Request("mediana", null, null, null)))
				.thenThrow(new CatalogLoads.LoadRunningException(running));
		when(loads.status(1)).thenReturn(Optional.of(running));
		when(loads.status(2)).thenReturn(Optional.empty());

		mvc.perform(post("/api/profiles/{p}/load", "pequena").contentType(MediaType.APPLICATION_JSON)
				.content("{\"seed\": 7, \"code\": \"mi-pyme\"}"))
				.andExpect(status().isAccepted())
				.andExpect(jsonPath("$.id").value(1))
				.andExpect(jsonPath("$.state").value("RUNNING"));
		mvc.perform(post("/api/profiles/{p}/load", "mediana")).andExpect(status().isConflict());
		mvc.perform(get("/api/loads/{id}", 1))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.step").value("NVD"))
				.andExpect(jsonPath("$.done").value(40))
				.andExpect(jsonPath("$.total").value(114));
		mvc.perform(get("/api/loads/{id}", 2)).andExpect(status().isNotFound());
	}

	/** A workstation of four layers and the service that uses its browser. */
	private static ScenarioFile catalogue(String code) {
		List<ComponentEntry> components = List.of(
				new ComponentEntry("C0001", "Puesto 01 · Dell Latitude 5420",
						"cpe:2.3:h:dell:latitude_5420:-:*:*:*:*:*:*:*", "-", "base de activos", null, null),
				new ComponentEntry("C0002", "Puesto 01 · firmware de Latitude 5420",
						"cpe:2.3:o:dell:latitude_5420_firmware:1.30.0:*:*:*:*:*:*:*", "1.30.0", "diccionario CPE de NVD",
						"C0001", null),
				new ComponentEntry("C0003", "Puesto 01 · Microsoft Windows 11-24h2-w",
						"cpe:2.3:o:microsoft:windows_11_24h2:10.0.26100.7623:*:*:*:*:*:x64:*", "10.0.26100.7623",
						"endoflife.date", "C0002", null),
				new ComponentEntry("C0004", "Puesto 01 · Firefox 149",
						"cpe:2.3:a:mozilla:firefox:149.0.2:*:*:*:*:*:*:*", "149.0.2", "endoflife.date", "C0003", null));
		ServiceEntry workstations = new ServiceEntry("S01", "Puestos de trabajo", MageritLevel.HIGH, MageritLevel.MEDIUM,
				MageritLevel.MEDIUM, Exposure.LAN, List.of("C0004"), Map.of());
		return new ScenarioFile(code, "Pyme pequeña (semilla 7)", "pyme", LocalDate.of(2026, 5, 1), 7L,
				List.of(workstations), components, List.of()).normalized();
	}

}
