package es.uclm.tfg.priorizacion.scenario.generator;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;

import org.junit.jupiter.api.Test;

import es.uclm.tfg.priorizacion.assetbase.AssetBaseFiles.Equipment;
import es.uclm.tfg.priorizacion.assetbase.SoftwareProduct;
import es.uclm.tfg.priorizacion.assetbase.SoftwareRelease;
import es.uclm.tfg.priorizacion.scenario.ComponentType;
import es.uclm.tfg.priorizacion.scenario.Exposure;
import es.uclm.tfg.priorizacion.scenario.MageritLevel;
import es.uclm.tfg.priorizacion.scenario.ScenarioFile;
import es.uclm.tfg.priorizacion.scenario.ScenarioFile.ComponentEntry;
import es.uclm.tfg.priorizacion.scenario.ScenarioFile.ServiceEntry;
import tools.jackson.databind.json.JsonMapper;

/**
 * The real profiles of scenarios/perfiles/ and the real function catalogue, with an invented asset base, invented
 * Git tags and an empty NVD dictionary, so nothing is downloaded.
 */
class CatalogGeneratorTest {

	private static final JsonMapper JSON = new JsonMapper();

	private static final FunctionCatalog CATALOG = JSON.readValue(
			Path.of("..", "scenarios", "catalogo-funciones.json").toFile(), FunctionCatalog.class);

	private static final OrganizationProfile SMALL = profile("pequena");

	private static final OrganizationProfile MEDIUM = profile("mediana");

	@Test
	void theSameSeedAlwaysGivesTheSameCatalogue() {
		assertThat(build(SMALL, null)).isEqualTo(build(SMALL, null));
		assertThat(build(SMALL, 7L)).isNotEqualTo(build(SMALL, null));
		assertThat(build(SMALL, null).seed()).isEqualTo(42L);
	}

	/**
	 * S3-1: the profiles written before a product could be chosen keep their catalogue, draw by draw. The programs of
	 * the small one can be read here; the digest covers every component and service of the three. It only has to
	 * change if a profile or the products of catalogo-funciones.json change.
	 */
	@Test
	void theProfilesWithNoChosenProductKeepTheirCatalogue() {
		Map<String, String> digests = Map.of("pequena", digest(build(SMALL, null)), "mediana", digest(build(MEDIUM, null)),
				"grande", digest(build(profile("grande"), null)));

		assertThat(digests).isEqualTo(Map.of("pequena", "a1db8be3a474e348", "mediana", "3782fc4b441170e1", "grande",
				"ce80d7b52e5cab1a"));
		assertThat(build(SMALL, null).components()).filteredOn(c -> c.name().endsWith(")"))
				.extracting(c -> c.name().split(" · ")[1])
				.containsExactly("wordpress 1.0 (Tienda online (CMS))", "http server 1.0 (Servidor web)",
						"php 1.0 (Intérprete del lenguaje de la web)", "postfix 1.0 (Servidor de correo)",
						"webmail 1.0 (Correo web)", "openssh 1.0 (Acceso remoto de administración (SSH))",
						"samba 1.0 (Ficheros compartidos)", "openssh 1.0 (Acceso remoto de administración (SSH))");
	}

	/** S3-1: the small profile draws WordPress and Apache; with PrestaShop and nginx chosen, only those two change. */
	@Test
	void aChosenProductReplacesTheDrawnOneAndNothingElseChanges() {
		List<ComponentEntry> drawn = build(SMALL, null).components();
		List<ComponentEntry> chosen = build(choosing(SMALL,
				Map.of("tienda-online", "prestashop_prestashop", "servidor-web", "f5_nginx")), null).components();

		assertThat(chosen).hasSameSizeAs(drawn);
		assertThat(chosen).filteredOn(c -> !drawn.contains(c)).extracting(c -> c.name().split(" · ")[1])
				.containsExactly("prestashop 1.0 (Tienda online (CMS))", "nginx 1.0 (Servidor web)");
	}

	/** S3-1: whatever the seed draws, the group has the product chosen. */
	@Test
	void theChosenProductIsThereWithAnySeed() {
		OrganizationProfile profile = choosing(MEDIUM, Map.of("servidor-web", "f5_nginx"));

		for (long seed = 1; seed <= 20; seed++) {
			assertThat(build(profile, seed).components()).as("seed " + seed)
					.filteredOn(c -> c.name().endsWith("(Servidor web)"))
					.isNotEmpty().allSatisfy(c -> assertThat(c.cpe()).contains(":f5:nginx:"));
		}
	}

	@Test
	void aProductTheFunctionDoesNotHaveIsNotGenerated() {
		OrganizationProfile wrong = choosing(SMALL, Map.of("servidor-web", "mysql_mysql"));

		assertThatThrownBy(() -> build(wrong, null)).isInstanceOf(IllegalArgumentException.class)
				.hasMessage("'mysql_mysql' is not a product of the function 'servidor-web'");
	}

	@Test
	void everyDeviceHasItsFirmwareAndEveryProgramRunsOnASystem() {
		ScenarioFile catalogue = build(MEDIUM, null);

		List<ComponentEntry> devices = catalogue.components().stream().filter(c -> c.runsOn() == null).toList();
		assertThat(devices).hasSize(4 + 80).allSatisfy(device -> assertThat(type(device)).isEqualTo(ComponentType.HARDWARE));
		for (ComponentEntry component : catalogue.components()) {
			List<String> stack = catalogue.stack(component.code());
			assertThat(type(catalogue.component(stack.getLast()))).isEqualTo(ComponentType.HARDWARE);
			if (type(component) == ComponentType.APPLICATION) {
				assertThat(stack).as(component.name()).hasSize(4);
			}
		}
		assertThat(catalogue.components()).hasSize(4 * 3 + (4 + 2 + 3 + 3) + 80 * 5);
	}

	@Test
	void theMakerIsDrawnBeforeTheModelAndOnlyAmongTheGroupsOnes() {
		ScenarioFile catalogue = build(MEDIUM, null);

		Map<String, Long> workstations = catalogue.components().stream()
				.filter(c -> c.runsOn() == null && c.name().startsWith("Puesto"))
				.collect(Collectors.groupingBy(c -> c.name().split(" · ")[1].split(" ")[0], Collectors.counting()));
		assertThat(workstations).as("Lenovo has two models here, but no more devices").containsOnlyKeys("Lenovo",
				"Dell", "Hewlett-Packard").allSatisfy((maker, count) -> assertThat(count).isBetween(15L, 40L));
		assertThat(catalogue.components()).filteredOn(c -> c.runsOn() == null && c.name().startsWith("Servidor"))
				.allSatisfy(server -> assertThat(server.name()).containsAnyOf("· Dell ", "· HPE "));
	}

	@Test
	void modelsWithoutTheirFirmwareInNvdAreNeverDrawn() {
		assertThat(build(MEDIUM, null).components()).noneMatch(c -> c.name().contains("Toshiba")
				|| c.name().contains("Intel S2600"));
	}

	@Test
	void theModelsAGroupExcludesAreNeverDrawn() {
		for (String name : List.of("pequena", "mediana", "grande")) {
			assertThat(build(profile(name), null).components()).as(name)
					.noneMatch(c -> c.name().contains("Edge Gateway"));
		}
		assertThat(build(withoutExcludedModels(MEDIUM), null).components())
				.as("without excludeModels the gateway is drawn as a workstation")
				.anyMatch(c -> c.name().startsWith("Puesto") && c.name().contains("Edge Gateway"));
	}

	@Test
	void eachLayerTakesItsVersionByItsRule() {
		ScenarioFile catalogue = build(MEDIUM, null);

		List<ComponentEntry> firmware = catalogue.components().stream()
				.filter(c -> c.name().contains("· firmware de")).toList();
		assertThat(firmware).hasSize(84)
				.allSatisfy(f -> assertThat(f.version()).isEqualTo(f.cpe().contains("poweredge_r240") ? "2.16.0" : "-"))
				.anyMatch(f -> f.version().equals("2.16.0"))
				.anyMatch(f -> f.versionSource().contains("ninguna versión"));
		assertThat(catalogue.components()).filteredOn(c -> c.cpe().contains(":microsoft:")).hasSize(80)
				.allSatisfy(w -> assertThat(w.cpe()).as("the highest build NVD knew 3 months before T")
						.isEqualTo("cpe:2.3:o:microsoft:windows_11_24h2:10.0.26100.7623:*:*:*:*:*:x64:*"));
		assertThat(catalogue.components()).filteredOn(c -> c.cpe().contains(":mozilla:firefox:"))
				.allSatisfy(f -> assertThat(f.version()).as("the branch 1 month before T").isEqualTo("149"));
		assertThat(catalogue.components()).filteredOn(c -> c.cpe().contains(":canonical:"))
				.allSatisfy(u -> assertThat(u.cpe()).isEqualTo("cpe:2.3:o:canonical:ubuntu_linux:24.04:*:*:*:lts:*:*:*"));
		assertThat(catalogue.components()).filteredOn(c -> c.cpe().contains(":apache:http_server:"))
				.allSatisfy(a -> assertThat(a.version()).isEqualTo("1.0"));
	}

	@Test
	void servicesUseTheirFunctionsAndTheProgramsOfTheirDevices() {
		ScenarioFile catalogue = build(SMALL, null);

		assertThat(catalogue.services()).extracting(ServiceEntry::name).containsExactly("Web corporativa", "Correo",
				"Ficheros compartidos", "Acceso remoto de administración", "Puestos de trabajo");
		ServiceEntry web = catalogue.services().getFirst();
		assertThat(web.components()).hasSize(3);
		assertThat(web.exposure()).isEqualTo(Exposure.DMZ);
		assertThat(List.of(web.confidentiality(), web.integrity(), web.availability()))
				.containsExactly(MageritLevel.MEDIUM, MageritLevel.HIGH, MageritLevel.HIGH);
		ServiceEntry workstations = catalogue.services().getLast();
		assertThat(workstations.components()).hasSize(20 * 2)
				.allSatisfy(code -> assertThat(catalogue.component(code).cpe()).containsAnyOf(":firefox:", ":libreoffice:"));
	}

	@Test
	void onlyWebApplicationsAreMarkedAsSuch() {
		ScenarioFile catalogue = build(SMALL, null);

		assertThat(catalogue.components()).filteredOn(ComponentEntry::isWebApplication).isNotEmpty()
				.allSatisfy(c -> assertThat(c.name()).containsAnyOf("(Tienda online", "(Servidor web)", "(Correo web)",
						"(Ficheros compartidos)"));
		assertThat(catalogue.components()).filteredOn(c -> c.cpe().contains(":php:"))
				.noneMatch(ComponentEntry::isWebApplication);
	}

	@Test
	void eachServiceTakesTheCoverageOfItsControlsFromTheProfile() {
		ScenarioFile catalogue = build(SMALL, null);

		assertThat(catalogue.services()).allSatisfy(service -> assertThat(service.controls())
				.containsEntry("VULNERABILITY_MANAGEMENT", 50).containsEntry("NETWORK_SEGREGATION", 50)
				.containsEntry("SECURE_AUTHENTICATION", 50));
		assertThat(catalogue.services()).filteredOn(s -> s.controls().containsKey("WEB_APPLICATION_FIREWALL"))
				.extracting(ServiceEntry::name).containsExactly("Web corporativa", "Correo");
	}

	@Test
	void anotherTAddsItsYearToTheCode() {
		ScenarioFile catalogue = CatalogGenerator.build(SMALL, CATALOG, new FakeSources(), null,
				LocalDate.of(2026, 5, 15));
		assertThat(catalogue.code()).isEqualTo("pequena-2026");
		assertThat(catalogue.name()).isEqualTo("Pyme pequeña (T = 15 de mayo de 2026)");
	}

	@Test
	void anotherSeedAddsItselfToTheCodeSoItDoesNotReplaceTheProfilesCatalogue() {
		ScenarioFile otherSeed = build(SMALL, 7L);
		assertThat(otherSeed.code()).isEqualTo("pequena-s7");
		assertThat(otherSeed.name()).isEqualTo("Pyme pequeña (semilla 7)");
		assertThat(build(SMALL, 42L).code()).as("the profile's own seed").isEqualTo("pequena");

		ScenarioFile both = CatalogGenerator.build(SMALL, CATALOG, new FakeSources(), 7L, LocalDate.of(2025, 5, 1));
		assertThat(both.code()).isEqualTo("pequena-2025-s7");
		assertThat(both.name()).isEqualTo("Pyme pequeña (T = 1 de mayo de 2025, semilla 7)");
	}

	@Test
	void withoutAnyBuildInNvdWindowsKeepsTheBaseBuild() {
		FakeSources noWindowsBuilds = new FakeSources() {
			@Override
			public List<CpeEntry> dictionary(String product) {
				return List.of();
			}
		};
		ScenarioFile catalogue = CatalogGenerator.build(SMALL, CATALOG, noWindowsBuilds, null, null);

		assertThat(catalogue.components()).filteredOn(c -> c.cpe().contains(":microsoft:")).first()
				.satisfies(w -> {
					assertThat(w.cpe()).isEqualTo("cpe:2.3:o:microsoft:windows_11_24h2:10.0.26100:*:*:*:*:*:x64:*");
					assertThat(w.versionSource()).contains("NVD no conocía ninguna versión");
				});
	}

	/** S2-5: with no Git repository, the highest plain release NVD knew 12 months before T (2025-05-01). */
	@Test
	void aProductWithoutARepositoryTakesItsVersionFromTheNvdDictionary() {
		FunctionCatalog.Candidate noRepo = new FunctionCatalog.Candidate("Product", "cpe:2.3:a:maker:product", null, null,
				null);
		FunctionCatalog catalog = new FunctionCatalog(null, CATALOG.functions().stream()
				.map(f -> new FunctionCatalog.Function(f.id(), f.name(), f.mageritType(), f.assetType(), List.of(noRepo)))
				.toList());
		FakeSources nvd = new FakeSources() {
			@Override
			public List<ReleasedVersion> releases(FunctionCatalog.Candidate candidate) {
				throw new AssertionError("Git must not be asked for " + candidate.key());
			}

			@Override
			public List<CpeEntry> dictionary(String product) {
				if (!product.equals(noRepo.cpe())) {
					return super.dictionary(product);
				}
				return List.of(CpeEntry.of(product + ":3.0.2:*:*:*:*:*:*:*", LocalDate.of(2021, 2, 19), false),
						CpeEntry.of(product + ":3.0.10:*:*:*:*:*:*:*", LocalDate.of(2021, 2, 19), false),
						CpeEntry.of(product + ":3.0.11:rc1:*:*:*:*:*:*", LocalDate.of(2021, 2, 19), false),
						CpeEntry.of(product + ":3.1.0:*:*:*:*:*:*:*", LocalDate.of(2026, 2, 1), false));
			}
		};
		ScenarioFile catalogue = CatalogGenerator.build(SMALL, catalog, nvd, null, null);

		assertThat(catalogue.components()).filteredOn(c -> c.cpe().contains(":maker:product:")).hasSize(6 + 2)
				.allSatisfy(c -> {
					assertThat(c.cpe()).isEqualTo("cpe:2.3:a:maker:product:3.0.10:*:*:*:*:*:*:*");
					assertThat(c.version()).isEqualTo("3.0.10");
					assertThat(c.versionSource()).contains("diccionario CPE de NVD", "2025-05-01", "aproximada");
				});
	}

	private static ScenarioFile build(OrganizationProfile profile, Long seed) {
		return CatalogGenerator.build(profile, CATALOG, new FakeSources(), seed, null);
	}

	private static OrganizationProfile profile(String name) {
		return JSON.readValue(Path.of("..", "scenarios", "perfiles", name + ".json").toFile(), OrganizationProfile.class);
	}

	/** The same profile with these products chosen in its first server. */
	static OrganizationProfile choosing(OrganizationProfile p, Map<String, String> products) {
		List<OrganizationProfile.DeviceGroup> groups = new ArrayList<>(p.devices());
		OrganizationProfile.DeviceGroup g = groups.getFirst();
		groups.set(0, new OrganizationProfile.DeviceGroup(g.role(), g.label(), g.count(), g.types(), g.vendors(),
				g.excludeModels(), g.systems(), g.functions(), products, g.programs(), g.patchDelayMonths()));
		return new OrganizationProfile(p.description(), p.code(), p.name(), p.basedOn(), p.sector(), p.referenceDate(),
				p.seed(), p.patchDelayMonths(), p.assetBase(), groups, p.services());
	}

	/** The same profile with no group excluding any model. */
	private static OrganizationProfile withoutExcludedModels(OrganizationProfile p) {
		List<OrganizationProfile.DeviceGroup> groups = p.devices().stream()
				.map(g -> new OrganizationProfile.DeviceGroup(g.role(), g.label(), g.count(), g.types(), g.vendors(), null,
						g.systems(), g.functions(), g.products(), g.programs(), g.patchDelayMonths()))
				.toList();
		return new OrganizationProfile(p.description(), p.code(), p.name(), p.basedOn(), p.sector(), p.referenceDate(),
				p.seed(),
				p.patchDelayMonths(), p.assetBase(), groups, p.services());
	}

	/** The first 16 hexadecimal digits of the SHA-256 of the catalogue as JSON. */
	private static String digest(ScenarioFile catalogue) {
		try {
			byte[] hash = MessageDigest.getInstance("SHA-256").digest(JSON.writeValueAsBytes(catalogue));
			return HexFormat.of().formatHex(hash, 0, 8);
		} catch (NoSuchAlgorithmException e) {
			throw new IllegalStateException(e);
		}
	}

	private static ComponentType type(ComponentEntry component) {
		return ComponentType.fromCpe(component.cpe());
	}

	/**
	 * A small asset base: three servers, four workstations and an IoT gateway that linuxhw files as Mini Pc, with
	 * their firmware, and two models without it.
	 */
	private static class FakeSources implements CatalogGenerator.Sources {

		private static final List<Equipment> EQUIPMENT = List.of(
				model("Server", "Dell", "PowerEdge R240", "dell:poweredge_r240"),
				model("Server", "Dell", "PowerEdge R340", "dell:poweredge_r340"),
				new Equipment("Server", "Intel", "Intel S2600", "cpe:2.3:h:intel:s2600", "", "linuxhw"),
				model("Server", "HPE", "ProLiant DL20 Gen10", "hpe:proliant_dl20_gen10"),
				model("Notebook", "Lenovo", "ThinkPad T14", "lenovo:thinkpad_t14"),
				model("Notebook", "Dell", "Latitude 5420", "dell:latitude_5420"),
				new Equipment("Notebook", "Toshiba", "Satellite C55", "", "", "linuxhw"),
				model("Desktop", "Hewlett-Packard", "EliteDesk 800 G6", "hp:elitedesk_800_g6"),
				model("Mini Pc", "Lenovo", "ThinkCentre M70q", "lenovo:thinkcentre_m70q"),
				model("Mini Pc", "Dell", "Edge Gateway 5000", "dell:edge_gateway_5000"));

		private static final Map<String, SoftwareProduct> SOFTWARE = Map.of(
				"ubuntu", product("ubuntu", "Ubuntu", "cpe:2.3:o:canonical:ubuntu_linux",
						release("25.04", "2025-04-17", "2026-01-17", "25.04", "2025-04-17"),
						release("24.04", "2024-04-25", "2029-05-31", "24.04.5", "2026-09-10"),
						release("22.04", "2022-04-21", "2027-06-01", "22.04.5", "2024-09-12")),
				"debian", product("debian", "Debian", "cpe:2.3:o:debian:debian_linux",
						release("12", "2023-06-10", "2028-06-30", "12.15", "2026-07-11"),
						release("11", "2021-08-14", "2026-08-31", "11.11", "2024-08-31")),
				"rhel", product("rhel", "Red Hat Enterprise Linux", "cpe:2.3:o:redhat:enterprise_linux",
						release("9", "2022-05-18", "2032-05-31", "9.9", "2026-11-11")),
				"windows", product("windows", "Microsoft Windows", "cpe:2.3:o:microsoft:windows",
						release("11-24h2-e", "2024-10-01", "2027-10-12", "10.0.26100", null),
						release("11-24h2-w", "2024-10-01", "2026-10-13", "10.0.26100", null),
						release("11-23h2-w", "2023-10-31", "2025-11-11", "10.0.22631", null),
						release("10-22h2", "2022-10-18", "2025-10-14", "10.0.19045", null)),
				"firefox", product("firefox", "Firefox", "cpe:2.3:a:mozilla:firefox",
						release("149", "2026-03-24", "2026-04-21", "149.0.2", "2026-04-07"),
						release("148", "2026-02-24", "2026-03-24", "148.0.2", "2026-03-10"),
						release("138", "2025-04-29", "2025-05-27", "138.0.4", "2025-05-17"),
						release("137", "2025-04-01", "2025-04-29", "137.0.2", "2025-04-15")),
				"libreoffice", product("libreoffice", "LibreOffice", "cpe:2.3:a:libreoffice:libreoffice",
						release("26.2", "2026-02-04", "2026-11-30", "26.2.7", "2026-11-03"),
						release("25.2", "2025-02-06", "2025-11-30", "25.2.7.2", "2025-12-11"),
						release("24.8", "2024-08-22", "2025-06-12", "24.8.7.2", "2025-05-14")));

		public List<Equipment> equipment() {
			return EQUIPMENT;
		}

		public Optional<SoftwareProduct> software(String product) {
			return Optional.ofNullable(SOFTWARE.get(product));
		}

		/** Only the R240 has versions in this dictionary. */
		public List<CpeEntry> firmware(String firmwareCpe) {
			if (!firmwareCpe.endsWith("poweredge_r240_firmware")) {
				return List.of();
			}
			return List.of(
					CpeEntry.of(firmwareCpe + ":2.5.1:*:*:*:*:*:*:*", LocalDate.of(2021, 6, 22), false),
					CpeEntry.of(firmwareCpe + ":2.16.0:*:*:*:*:*:*:*", LocalDate.of(2025, 1, 28), false),
					CpeEntry.of(firmwareCpe + ":2.18.0:*:*:*:*:*:*:*", LocalDate.of(2026, 1, 15), false));
		}

		/** Every product released 1.0 in 2024 and 2.0 in 2026. */
		public List<ReleasedVersion> releases(FunctionCatalog.Candidate candidate) {
			return List.of(
					new ReleasedVersion("1.0", "", LocalDate.of(2024, 1, 10), "v1.0", "git:" + candidate.repo()),
					new ReleasedVersion("2.0", "", LocalDate.of(2026, 1, 10), "v2.0", "git:" + candidate.repo()));
		}

		public List<String> cpeNames(String matchString) {
			return List.of();
		}

		/** Three builds of Windows 11 24H2, added to NVD in March 2025, January 2026 and March 2026. */
		public List<CpeEntry> dictionary(String product) {
			if (!product.equals("cpe:2.3:o:microsoft:windows_11_24h2")) {
				return List.of();
			}
			return List.of(
					CpeEntry.of(product + ":10.0.26100.3476:*:*:*:*:*:x64:*", LocalDate.of(2025, 3, 11), false),
					CpeEntry.of(product + ":10.0.26100.7623:*:*:*:*:*:x64:*", LocalDate.of(2026, 1, 13), false),
					CpeEntry.of(product + ":10.0.26100.8000:*:*:*:*:*:x64:*", LocalDate.of(2026, 3, 10), false));
		}

		private static Equipment model(String type, String vendor, String model, String cpe) {
			return new Equipment(type, vendor, model, "cpe:2.3:h:" + cpe, "cpe:2.3:o:" + cpe + "_firmware", "linuxhw");
		}

		private static SoftwareProduct product(String name, String label, String cpe, SoftwareRelease... releases) {
			return new SoftwareProduct(name, label, "os", cpe, List.of(releases));
		}

		private static SoftwareRelease release(String name, String date, String eol, String latest, String latestDate) {
			return new SoftwareRelease(name, LocalDate.parse(date), LocalDate.parse(eol), null, latest,
					latestDate == null ? null : LocalDate.parse(latestDate));
		}
	}

}
