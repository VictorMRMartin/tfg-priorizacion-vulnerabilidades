package es.uclm.tfg.priorizacion.web;

import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.hasSize;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doReturn;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.file.Path;
import java.time.LocalDate;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MockMvc;

import es.uclm.tfg.priorizacion.scenario.generator.OrganizationProfile;
import es.uclm.tfg.priorizacion.scenario.generator.ProfileFiles;
import tools.jackson.databind.json.JsonMapper;

/**
 * S2-4: the API of the page «Perfiles», with the real profiles and catalogue. Saving a valid profile is stubbed, so
 * nothing is written in scenarios/perfiles/ (ProfileFilesTest saves them in a temporary folder).
 */
@SpringBootTest
@AutoConfigureMockMvc
class ProfileControllerTest {

	private static final JsonMapper JSON = new JsonMapper();

	@Autowired
	private MockMvc mvc;

	@MockitoSpyBean
	private ProfileFiles files;

	@Test
	void theFunctionsOfTheCatalogue() throws Exception {
		mvc.perform(get("/api/functions"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.length()").value(18))
				.andExpect(jsonPath("$[0].id").value("tienda-online"))
				.andExpect(jsonPath("$[0].name").value("Tienda online (CMS)"))
				.andExpect(jsonPath("$[0].webApplication").value(true))
				.andExpect(jsonPath("$[2].webApplication").value(false));
	}

	/** S2-5: every function says the MAGERIT v3 asset type it corresponds to, with its name in book II. */
	@Test
	void eachFunctionHasItsMageritAssetType() throws Exception {
		mvc.perform(get("/api/functions"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$[*].mageritType", hasSize(18)))
				.andExpect(jsonPath("$[?(@.id == 'base-datos')].mageritType").value(contains("SW.std.dbms")))
				.andExpect(jsonPath("$[?(@.id == 'base-datos')].mageritName")
						.value(contains("sistema de gestión de bases de datos")))
				.andExpect(jsonPath("$[?(@.id == 'cortafuegos')].mageritType").value(contains("HW.network.firewall")));
	}

	/** S3-1: the products to choose from, with the key a profile saves and the name the page shows. */
	@Test
	void eachFunctionHasItsProducts() throws Exception {
		mvc.perform(get("/api/functions"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$[?(@.id == 'base-datos')].products[*].name")
						.value(contains("MySQL", "MariaDB", "PostgreSQL")))
				.andExpect(jsonPath("$[?(@.id == 'servidor-web')].products[*].key")
						.value(contains("apache_http_server", "f5_nginx")));
	}

	@Test
	void aWholeProfileToCopy() throws Exception {
		mvc.perform(get("/api/profiles/{code}", "pequena"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.code").value("pequena"))
				.andExpect(jsonPath("$.basedOn").doesNotExist())
				.andExpect(jsonPath("$.devices[0].functions").value(hasItem("correo")))
				.andExpect(jsonPath("$.devices[2].count").value(20))
				.andExpect(jsonPath("$.services[4].roles[0]").value("puesto"))
				.andExpect(jsonPath("$.services[1].c").value("A"));
		mvc.perform(get("/api/profiles/{code}", "no-such-profile")).andExpect(status().isNotFound());
	}

	/** Acceptance criterion: the endpoint that saves the profile. */
	@Test
	void aValidCopyIsSavedAndListed() throws Exception {
		OrganizationProfile copy = copy("gestoria-test", "Gestoría (prueba)", LocalDate.of(2026, 5, 1));
		doReturn(copy).when(files).save(any());

		mvc.perform(put("/api/profiles/{code}", "gestoria-test").contentType(MediaType.APPLICATION_JSON)
				.content(JSON.writeValueAsString(copy)))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.code").value("gestoria-test"))
				.andExpect(jsonPath("$.basedOn").value("pequena"))
				.andExpect(jsonPath("$.devices").value(22))
				.andExpect(jsonPath("$.services").value(5));
	}

	@Test
	void aProfileWrittenByHandIsNotChangedAndAWrongOneIsRefused() throws Exception {
		mvc.perform(put("/api/profiles/{code}", "pequena").contentType(MediaType.APPLICATION_JSON)
				.content(JSON.writeValueAsString(copy("pequena", "Otra pyme", LocalDate.of(2026, 5, 1)))))
				.andExpect(status().isConflict());
		mvc.perform(put("/api/profiles/{code}", "otro-codigo").contentType(MediaType.APPLICATION_JSON)
				.content(JSON.writeValueAsString(copy("gestoria-test", "Gestoría (prueba)", LocalDate.of(2026, 5, 1)))))
				.andExpect(status().isBadRequest());
		mvc.perform(put("/api/profiles/{code}", "gestoria-test").contentType(MediaType.APPLICATION_JSON)
				.content(JSON.writeValueAsString(copy("gestoria-test", "Gestoría (prueba)", LocalDate.of(2020, 1, 1)))))
				.andExpect(status().isBadRequest());
		mvc.perform(put("/api/profiles/{code}", "gestoria-test").contentType(MediaType.APPLICATION_JSON)
				.content(JSON.writeValueAsString(copy("gestoria-test", "Pyme mediana", LocalDate.of(2026, 5, 1)))))
				.andExpect(status().isBadRequest())
				.andExpect(status().reason(containsString("already called")));
	}

	/** The small profile under another code and name, copied from it. */
	private static OrganizationProfile copy(String code, String name, LocalDate t) {
		OrganizationProfile p = JSON.readValue(Path.of("..", "scenarios", "perfiles", "pequena.json").toFile(),
				OrganizationProfile.class);
		return new OrganizationProfile("Copia de prueba.", code, name, "pequena", p.sector(), t, p.seed(),
				p.patchDelayMonths(), p.assetBase(), p.devices(), p.services());
	}

}
