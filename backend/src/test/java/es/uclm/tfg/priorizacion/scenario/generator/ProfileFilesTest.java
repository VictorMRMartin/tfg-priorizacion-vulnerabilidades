package es.uclm.tfg.priorizacion.scenario.generator;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.spy;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import es.uclm.tfg.priorizacion.config.AppProperties;
import es.uclm.tfg.priorizacion.scenario.Exposure;
import tools.jackson.databind.json.JsonMapper;

/**
 * S2-4: saving the profiles made in the page «Perfiles», in a temporary scenarios/ with the real profiles and
 * catalogue. The generation is stubbed (the asset base lives in data/, which is not in the repository).
 */
class ProfileFilesTest {

	private static final JsonMapper JSON = new JsonMapper();

	@TempDir
	private Path scenarios;

	private CatalogGenerator generator;

	private ProfileFiles files;

	@BeforeEach
	void copyTheRealProfiles() throws IOException {
		Path real = Path.of("..", "scenarios");
		Files.createDirectories(scenarios.resolve("perfiles"));
		Files.copy(real.resolve("catalogo-funciones.json"), scenarios.resolve("catalogo-funciones.json"));
		for (String code : List.of("pequena", "mediana")) {
			Files.copy(real.resolve("perfiles").resolve(code + ".json"),
					scenarios.resolve("perfiles").resolve(code + ".json"));
		}
		AppProperties properties = new AppProperties("data", scenarios.toString(), null, null, null, null);
		generator = spy(new CatalogGenerator(properties, JSON, null, null));
		doReturn(null).when(generator).catalogue(any(OrganizationProfile.class), isNull(), isNull());
		files = new ProfileFiles(properties, JSON, generator);
	}

	/** Acceptance criterion: the profile saved is offered by «Generar catálogo», which lists scenarios/perfiles/. */
	@Test
	void aCopyIsSavedNextToTheProfilesAndGeneratorOffersIt() {
		OrganizationProfile saved = files.save(gestoria());

		assertThat(scenarios.resolve("perfiles").resolve("gestoria.json")).exists();
		OrganizationProfile read = files.read("gestoria").orElseThrow();
		assertThat(read.basedOn()).isEqualTo("pequena");
		assertThat(read.seed()).isEqualTo(7L);
		assertThat(read.devices()).extracting(OrganizationProfile.DeviceGroup::count).containsExactly(1, 1, 8);
		assertThat(read.services()).extracting(OrganizationProfile.ServiceSpec::controls)
				.isEqualTo(saved.services().stream().map(OrganizationProfile.ServiceSpec::controls).toList());
		assertThat(generator.profiles()).extracting(OrganizationProfile::code).contains("gestoria");
	}

	/** S3-1: the product chosen is kept; a group with none says nothing, as the profiles saved before. */
	@Test
	void theChosenProductsAreSavedAndAGroupWithNoneSaysNothing() throws IOException {
		files.save(gestoria());

		assertThat(files.read("gestoria").orElseThrow().devices()).extracting(OrganizationProfile.DeviceGroup::products)
				.containsExactly(Map.of("servidor-web", "f5_nginx"), Map.of(), Map.of());
		assertThat(Files.readString(scenarios.resolve("perfiles").resolve("gestoria.json")))
				.containsOnlyOnce("\"products\"");
	}

	@Test
	void aNewServiceGetsTheDefaultControlsAndTheWafOnlyInTheDmzWithAWebApplication() {
		OrganizationProfile saved = files.save(gestoria());

		assertThat(service(saved, "Clientes").controls()).as("LAN, Nextcloud is a web application").containsOnlyKeys(
				"VULNERABILITY_MANAGEMENT", "NETWORK_SEGREGATION", "SECURE_AUTHENTICATION");
		assertThat(service(saved, "Web de la gestoría").controls()).as("DMZ with WordPress")
				.containsEntry("WEB_APPLICATION_FIREWALL", 50).hasSize(4);
		assertThat(service(saved, "Acceso remoto de administración").controls()).as("kept as the copy had them")
				.isEqualTo(service(ProfileCheckTest.profile("pequena"), "Acceso remoto de administración").controls());
	}

	@Test
	void aProfileWrittenByHandIsNeverChanged() {
		OrganizationProfile pequena = ProfileCheckTest.profile("pequena");
		OrganizationProfile changed = new OrganizationProfile(pequena.description(), "pequena", "Otra pyme", "mediana",
				pequena.sector(), pequena.referenceDate(), pequena.seed(), pequena.patchDelayMonths(),
				pequena.assetBase(), pequena.devices(), pequena.services());

		assertThatThrownBy(() -> files.save(changed)).isInstanceOf(ProfileFiles.HandWrittenProfileException.class);
	}

	@Test
	void aProfileMadeHereCanBeChangedButNotGivenAnotherProfilesName() {
		files.save(gestoria());
		OrganizationProfile renamed = rename(gestoria(), "Gestoría Martínez");
		files.save(renamed);
		assertThat(files.read("gestoria")).get().extracting(OrganizationProfile::name).isEqualTo("Gestoría Martínez");

		assertThatThrownBy(() -> files.save(rename(gestoria(), "pyme PEQUEÑA")))
				.isInstanceOf(IllegalArgumentException.class).hasMessageContaining("is already called 'Pyme pequeña'");
	}

	/** Acceptance criterion: a profile that cannot be generated is not saved. */
	@Test
	void aProfileThatCannotBeGeneratedOrHasProblemsIsNotSaved() {
		doThrow(new IllegalStateException("'windows' has no supported branch on 2021-10-01"))
				.when(generator).catalogue(any(OrganizationProfile.class), isNull(), isNull());

		assertThatThrownBy(() -> files.save(gestoria())).isInstanceOf(IllegalArgumentException.class)
				.hasMessage("The profile cannot be generated: 'windows' has no supported branch on 2021-10-01");
		OrganizationProfile noBase = new OrganizationProfile(null, "gestoria", "Gestoría", null, "pyme",
				gestoria().referenceDate(), 42L, 12, gestoria().assetBase(), gestoria().devices(), gestoria().services());
		assertThatThrownBy(() -> files.save(noBase)).isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("basedOn");
		assertThatThrownBy(() -> files.save(rename(gestoria(), " "))).isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("no name");
		assertThat(scenarios.resolve("perfiles").resolve("gestoria.json")).doesNotExist();
	}

	/**
	 * The example of a gestoría, copied from the small profile: the web server keeps only the shop and SSH, the files
	 * server also has Nextcloud's function, and there are 8 workstations. Its web server is nginx, chosen (S3-1).
	 */
	private static OrganizationProfile gestoria() {
		OrganizationProfile p = ProfileCheckTest.profile("pequena");
		List<OrganizationProfile.DeviceGroup> devices = new ArrayList<>();
		for (OrganizationProfile.DeviceGroup g : p.devices()) {
			List<String> functions = g.label().startsWith("Servidor web")
					? List.of("tienda-online", "servidor-web", "lenguaje-web", "acceso-remoto")
					: g.functions();
			Map<String, String> products = g.label().startsWith("Servidor web") ? Map.of("servidor-web", "f5_nginx") : null;
			devices.add(new OrganizationProfile.DeviceGroup(g.role(), g.label(), g.role().equals("puesto") ? 8 : 1,
					g.types(), g.vendors(), g.excludeModels(), g.systems(), functions, products, g.programs(),
					g.patchDelayMonths()));
		}
		List<OrganizationProfile.ServiceSpec> services = List.of(
				new OrganizationProfile.ServiceSpec("Web de la gestoría", Exposure.DMZ, "B", "M", "M",
						List.of("tienda-online", "servidor-web", "lenguaje-web"), List.of(), null),
				new OrganizationProfile.ServiceSpec("Clientes", Exposure.LAN, "MA", "A", "M", List.of("ficheros"),
						List.of(), null),
				p.services().get(3),
				new OrganizationProfile.ServiceSpec("Puestos", Exposure.LAN, "A", "M", "M", List.of(), List.of("puesto"),
						Map.of("VULNERABILITY_MANAGEMENT", 80)));
		return new OrganizationProfile("Gestoría de 8 personas.", "gestoria", "Gestoría", "pequena", p.sector(),
				p.referenceDate(), 7L, p.patchDelayMonths(), p.assetBase(), devices, services);
	}

	private static OrganizationProfile rename(OrganizationProfile p, String name) {
		return new OrganizationProfile(p.description(), p.code(), name, p.basedOn(), p.sector(), p.referenceDate(),
				p.seed(), p.patchDelayMonths(), p.assetBase(), p.devices(), p.services());
	}

	private static OrganizationProfile.ServiceSpec service(OrganizationProfile p, String name) {
		return p.services().stream().filter(s -> s.name().equals(name)).findFirst().orElseThrow();
	}

}
