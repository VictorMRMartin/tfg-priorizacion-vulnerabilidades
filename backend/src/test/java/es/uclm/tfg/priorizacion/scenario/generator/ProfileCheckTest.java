package es.uclm.tfg.priorizacion.scenario.generator;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.UnaryOperator;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import es.uclm.tfg.priorizacion.scenario.Exposure;
import tools.jackson.databind.json.JsonMapper;

/** S2-4: what stops a profile written in the page «Perfiles» from being saved, with the real profiles and catalogue. */
class ProfileCheckTest {

	private static final JsonMapper JSON = new JsonMapper();

	private static final FunctionCatalog CATALOG = JSON.readValue(
			Path.of("..", "scenarios", "catalogo-funciones.json").toFile(), FunctionCatalog.class);

	private static final OrganizationProfile SMALL = profile("pequena");

	@ParameterizedTest
	@ValueSource(strings = { "pequena", "mediana", "grande" })
	void theProfilesWrittenByHandPassWithoutWarnings(String code) {
		ProfileCheck.Result result = ProfileCheck.of(profile(code), CATALOG);

		assertThat(result.problems()).isEmpty();
		assertThat(result.warnings()).isEmpty();
		assertThat(result.ok()).isTrue();
	}

	/** Acceptance criterion: a service that uses a function no server has cannot be generated, so it is not saved. */
	@Test
	void aServiceUsingAFunctionNoServerHasIsAProblem() {
		OrganizationProfile withVpn = withServices(SMALL, services -> {
			services.add(service("Teletrabajo", List.of("vpn"), List.of()));
			return services;
		});

		assertThat(ProfileCheck.of(withVpn, CATALOG).problems())
				.containsExactly("'Teletrabajo' uses 'vpn', which no device of the profile has");
	}

	/** Acceptance criterion: a server function no service uses is allowed, with a warning. */
	@Test
	void aServerFunctionNoServiceUsesIsAWarning() {
		OrganizationProfile noMail = withServices(SMALL, services -> {
			services.removeIf(s -> s.name().equals("Correo"));
			return services;
		});

		ProfileCheck.Result result = ProfileCheck.of(noMail, CATALOG);

		assertThat(result.ok()).isTrue();
		assertThat(result.warnings()).containsExactly(
				"'Servidor web y de correo' has 'correo', which no service uses",
				"'Servidor web y de correo' has 'webmail', which no service uses");
	}

	@Test
	void aGroupNoServiceUsesIsOneWarning() {
		OrganizationProfile noFiles = withServices(SMALL, services -> {
			services.removeIf(s -> s.name().equals("Ficheros compartidos") || s.name().startsWith("Acceso remoto"));
			return services;
		});

		assertThat(ProfileCheck.of(noFiles, CATALOG).warnings()).containsExactly(
				"'Servidor web y de correo' has 'acceso-remoto', which no service uses",
				"No service uses 'Servidor de ficheros'");
	}

	@Test
	void namesValuationsFunctionsAndRolesMustExist() {
		OrganizationProfile wrong = withServices(SMALL, services -> {
			services.add(service("Correo", List.of("correo"), List.of()));
			services.add(new OrganizationProfile.ServiceSpec(" ", Exposure.LAN, "M", "X", "M", List.of("erp"),
					List.of("impresora"), null));
			services.add(service("Nada", List.of(), List.of()));
			return services;
		});

		assertThat(ProfileCheck.of(wrong, CATALOG).problems()).containsExactly(
				"Two services are called 'Correo'",
				"A service has no name",
				"' ' needs its confidentiality, integrity and availability: MB, B, M, A or MA",
				"' ' uses 'erp', which no device of the profile has",
				"' ' uses the devices of role 'impresora', which the profile does not have",
				"'Nada' uses no function and no device");
	}

	/** S3-1: only the products the catalogue has for a function of the server can be chosen. */
	@Test
	void aChosenProductMustBeOneOfAFunctionOfTheServer() {
		Map<String, String> wrong = new LinkedHashMap<>();
		wrong.put("servidor-web", "mysql_mysql");
		wrong.put("base-datos", "mariadb_mariadb");

		assertThat(ProfileCheck.of(CatalogGeneratorTest.choosing(SMALL, wrong), CATALOG).problems()).containsExactly(
				"'Servidor web y de correo' chooses 'mysql_mysql', which is not a product of 'servidor-web'",
				"'Servidor web y de correo' chooses a product for 'base-datos', a function it does not have");
		OrganizationProfile right = CatalogGeneratorTest.choosing(SMALL, Map.of("servidor-web", "f5_nginx"));
		assertThat(ProfileCheck.of(right, CATALOG).ok()).isTrue();
	}

	@Test
	void theCodeIsAFileNameAndEveryGroupHasDevices() {
		OrganizationProfile wrong = new OrganizationProfile(SMALL.description(), "../Mi Pyme", "", "pequena",
				SMALL.sector(), SMALL.referenceDate(), -1L, SMALL.patchDelayMonths(), SMALL.assetBase(),
				SMALL.devices().stream().map(g -> new OrganizationProfile.DeviceGroup(g.role(), "Puesto", 0, g.types(),
						g.vendors(), g.excludeModels(), g.systems(), g.functions(), g.products(), g.programs(),
						g.patchDelayMonths()))
						.toList(),
				SMALL.services());

		assertThat(ProfileCheck.of(wrong, CATALOG).problems()).contains(
				"The code must be up to 40 lowercase letters, digits and hyphens, and not 'perfiles'",
				"The profile has no name",
				"The seed must be a whole number of 0 or more",
				"Two groups of devices are called 'Puesto'",
				"'Puesto' must have between 1 and " + ProfileCheck.MAX_COUNT + " devices");
		assertThat(ProfileCheck.of(withCode(SMALL, "perfiles"), CATALOG).ok()).isFalse();
		assertThat(ProfileCheck.of(withCode(SMALL, "gestoria-2"), CATALOG).ok()).isTrue();
	}

	private static OrganizationProfile.ServiceSpec service(String name, List<String> functions, List<String> roles) {
		return new OrganizationProfile.ServiceSpec(name, Exposure.DMZ, "A", "M", "M", functions, roles, null);
	}

	private static OrganizationProfile withServices(OrganizationProfile p,
			UnaryOperator<List<OrganizationProfile.ServiceSpec>> change) {
		return new OrganizationProfile(p.description(), p.code(), p.name(), p.basedOn(), p.sector(), p.referenceDate(),
				p.seed(), p.patchDelayMonths(), p.assetBase(), p.devices(), change.apply(new ArrayList<>(p.services())));
	}

	private static OrganizationProfile withCode(OrganizationProfile p, String code) {
		return new OrganizationProfile(p.description(), code, p.name(), p.basedOn(), p.sector(), p.referenceDate(),
				p.seed(), p.patchDelayMonths(), p.assetBase(), p.devices(), p.services());
	}

	static OrganizationProfile profile(String name) {
		return JSON.readValue(Path.of("..", "scenarios", "perfiles", name + ".json").toFile(), OrganizationProfile.class);
	}

}
