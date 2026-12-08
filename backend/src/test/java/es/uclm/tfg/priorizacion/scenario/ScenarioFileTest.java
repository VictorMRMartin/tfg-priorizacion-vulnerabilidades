package es.uclm.tfg.priorizacion.scenario;

import static es.uclm.tfg.priorizacion.scenario.MageritLevel.HIGH;
import static es.uclm.tfg.priorizacion.scenario.MageritLevel.LOW;
import static es.uclm.tfg.priorizacion.scenario.MageritLevel.MEDIUM;
import static es.uclm.tfg.priorizacion.scenario.MageritLevel.VERY_HIGH;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;

import java.nio.file.Path;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import es.uclm.tfg.priorizacion.scenario.ScenarioFile.AssetEntry;
import es.uclm.tfg.priorizacion.scenario.ScenarioFile.ComponentEntry;
import es.uclm.tfg.priorizacion.scenario.ScenarioFile.ServiceEntry;
import tools.jackson.databind.json.JsonMapper;

/**
 * S1-6: services with their valuation, components with their layers, and sprint 0 files converted. S1-7: the
 * controls of each service and the web applications.
 */
class ScenarioFileTest {

	private static final LocalDate T = LocalDate.of(2026, 5, 1);

	@Test
	void aSprint0FileBecomesOneServicePerBusinessFunction() {
		ScenarioFile file = legacy(
				asset("A01", "tienda-online", "cpe:2.3:a:prestashop:prestashop:8.2.1:*:*:*:*:*:*:*", Exposure.DMZ,
						HIGH, MEDIUM, VERY_HIGH),
				asset("A02", "correo", "cpe:2.3:a:postfix:postfix:3.8.4:*:*:*:*:*:*:*", Exposure.LAN,
						MEDIUM, MEDIUM, HIGH),
				asset("A03", "tienda-online", "cpe:2.3:a:php:php:8.2.20:*:*:*:*:*:*:*", Exposure.LAN,
						VERY_HIGH, LOW, MEDIUM));

		ScenarioFile normalized = file.normalized();

		assertThat(normalized.services())
				.extracting(ServiceEntry::code, ServiceEntry::name, ServiceEntry::components)
				.containsExactly(tuple("S01", "tienda-online", List.of("A01", "A03")),
						tuple("S02", "correo", List.of("A02")));
		// The highest valuation of its assets in each dimension, and the most exposed position
		ServiceEntry shop = normalized.services().getFirst();
		assertThat(List.of(shop.confidentiality(), shop.integrity(), shop.availability()))
				.containsExactly(VERY_HIGH, MEDIUM, VERY_HIGH);
		assertThat(shop.exposure()).isEqualTo(Exposure.DMZ);
		assertThat(normalized.components())
				.extracting(ComponentEntry::code, ComponentEntry::name, ComponentEntry::cpe, ComponentEntry::runsOn)
				.containsExactly(
						tuple("A01", "prestashop", "cpe:2.3:a:prestashop:prestashop:8.2.1:*:*:*:*:*:*:*", null),
						tuple("A02", "postfix", "cpe:2.3:a:postfix:postfix:3.8.4:*:*:*:*:*:*:*", null),
						tuple("A03", "php", "cpe:2.3:a:php:php:8.2.20:*:*:*:*:*:*:*", null));
		assertThat(normalized.assets()).isEmpty();
	}

	@Test
	void theStackOfAProgramGoesDownThroughItsSystemAndFirmwareToTheDevice() {
		ScenarioFile file = layered().normalized();

		assertThat(file.stack("C04")).containsExactly("C04", "C03", "C02", "C01");
		assertThat(file.stack("C01")).containsExactly("C01");
	}

	@Test
	void aServiceCountsEveryLayerUnderItsComponents() {
		ScenarioFile file = layered().normalized();

		// Each service lists only its program, but a CVE in the server's firmware hits both
		assertThat(file.servicesOf("C02")).extracting(ServiceEntry::code).containsExactly("S01", "S02");
		assertThat(file.servicesOf("C05")).extracting(ServiceEntry::code).containsExactly("S02");
	}

	/** S1-17: for a big catalogue the services of every component are worked out at once, with the same result. */
	@Test
	void theServicesOfEveryComponentAtOnce() {
		ScenarioFile file = layered().normalized();

		Map<String, List<ServiceEntry>> byComponent = file.servicesByComponent();

		assertThat(byComponent).containsOnlyKeys("C01", "C02", "C03", "C04", "C05");
		assertThat(byComponent.get("C02")).extracting(ServiceEntry::code).containsExactly("S01", "S02");
		assertThat(byComponent.get("C04")).extracting(ServiceEntry::code).containsExactly("S01");
		assertThat(byComponent.get("C05")).extracting(ServiceEntry::code).containsExactly("S02");
	}

	@Test
	void aServiceMustUseComponentsOfTheScenario() {
		ScenarioFile file = file(List.of(service("S01", "C09")), layeredComponents());

		assertThatThrownBy(file::normalized)
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("S01")
				.hasMessageContaining("C09");
	}

	@Test
	void aServiceNeedsAtLeastOneComponent() {
		ScenarioFile file = file(List.of(service("S01")), layeredComponents());

		assertThatThrownBy(file::normalized)
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("S01");
	}

	@Test
	void aComponentMustRunOnAComponentOfTheScenario() {
		ScenarioFile file = file(List.of(service("S01", "C01")),
				List.of(component("C01", "cpe:2.3:a:php:php:8.2.20:*:*:*:*:*:*:*", "C07")));

		assertThatThrownBy(file::normalized)
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("C01")
				.hasMessageContaining("C07");
	}

	@Test
	void layersCannotRunOnEachOtherInACircle() {
		ScenarioFile file = file(List.of(service("S01", "C01")), List.of(
				component("C01", "cpe:2.3:o:canonical:ubuntu_linux:22.04:*:*:*:lts:*:*:*", "C02"),
				component("C02", "cpe:2.3:o:dell:poweredge_r240_firmware:2.16.0:*:*:*:*:*:*:*", "C01")));

		assertThatThrownBy(file::normalized)
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("C01");
	}

	@Test
	void componentCodesAreUnique() {
		ScenarioFile file = file(List.of(service("S01", "C01")), List.of(
				component("C01", "cpe:2.3:a:php:php:8.2.20:*:*:*:*:*:*:*", null),
				component("C01", "cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*", null)));

		assertThatThrownBy(file::normalized)
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("C01");
	}

	/** Acceptance criterion: the example scenario has a device with its firmware, its system and its programs. */
	@Test
	void theExampleScenarioHasADeviceWithItsFirmwareSystemAndPrograms() {
		ScenarioFile file = new JsonMapper()
				.readValue(Path.of("..", "scenarios", "prueba", "escenario.json").toFile(), ScenarioFile.class)
				.normalized();

		for (ServiceEntry service : file.services()) {
			for (String program : service.components()) {
				List<ComponentType> layers = file.stack(program).stream()
						.map(code -> ComponentType.fromCpe(file.component(code).cpe()))
						.toList();
				// program -> operating system -> firmware -> device
				assertThat(layers).containsExactly(ComponentType.APPLICATION, ComponentType.OS_FIRMWARE,
						ComponentType.OS_FIRMWARE, ComponentType.HARDWARE);
			}
		}
		assertThat(file.services()).isNotEmpty();
	}

	/** S1-7: each service says how much of each control it has, and a program can be a web application. */
	@Test
	void theExampleScenarioSaysTheControlsOfEachServiceAndWhichProgramIsAWebApplication() {
		ScenarioFile file = new JsonMapper()
				.readValue(Path.of("..", "scenarios", "prueba", "escenario.json").toFile(), ScenarioFile.class)
				.normalized();

		assertThat(file.services().getFirst().controls())
				.containsEntry("NETWORK_SEGREGATION", 100)
				.containsEntry("WEB_APPLICATION_FIREWALL", 100);
		assertThat(file.services().get(1).controls()).doesNotContainKey("WEB_APPLICATION_FIREWALL");
		assertThat(file.component("C04").isWebApplication()).isTrue();
		assertThat(file.component("C05").isWebApplication()).isFalse();
	}

	@Test
	void onlyAProgramCanBeAWebApplication() {
		List<ComponentEntry> components = new ArrayList<>(layeredComponents());
		components.set(2, new ComponentEntry("C03", "ubuntu linux",
				"cpe:2.3:o:canonical:ubuntu_linux:22.04:*:*:*:lts:*:*:*", "22.04", "manual", "C02", true));
		ScenarioFile file = file(List.of(service("S01", "C04")), components);

		assertThatThrownBy(file::normalized)
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("C03");
	}

	@Test
	void aCoverageOutside0To100IsRejected() {
		ServiceEntry web = new ServiceEntry("S01", "Web", MEDIUM, HIGH, HIGH, Exposure.DMZ, List.of("C04"),
				Map.of("WEB_APPLICATION_FIREWALL", 150));
		ScenarioFile file = file(List.of(web), layeredComponents());

		assertThatThrownBy(file::normalized)
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("WEB_APPLICATION_FIREWALL");
	}

	/** A Dell server with its firmware and Ubuntu; Apache serves the web and OpenSSH the remote access. */
	private static ScenarioFile layered() {
		return file(List.of(service("S01", "C04"), service("S02", "C05")), layeredComponents());
	}

	private static List<ComponentEntry> layeredComponents() {
		return List.of(
				component("C01", "cpe:2.3:h:dell:poweredge_r240:-:*:*:*:*:*:*:*", null),
				component("C02", "cpe:2.3:o:dell:poweredge_r240_firmware:2.16.0:*:*:*:*:*:*:*", "C01"),
				component("C03", "cpe:2.3:o:canonical:ubuntu_linux:22.04:*:*:*:lts:*:*:*", "C02"),
				component("C04", "cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*", "C03"),
				component("C05", "cpe:2.3:a:openbsd:openssh:9.6:-:*:*:*:*:*:*", "C03"));
	}

	private static ScenarioFile file(List<ServiceEntry> services, List<ComponentEntry> components) {
		return new ScenarioFile("test", "Test", null, T, null, services, components, null);
	}

	private static ServiceEntry service(String code, String... components) {
		return new ServiceEntry(code, "Service " + code, MEDIUM, HIGH, HIGH, Exposure.DMZ, Arrays.asList(components),
				null);
	}

	private static ComponentEntry component(String code, String cpe, String runsOn) {
		return new ComponentEntry(code, cpe.split(":")[4], cpe, cpe.split(":")[5], "manual", runsOn, null);
	}

	private static ScenarioFile legacy(AssetEntry... assets) {
		return new ScenarioFile("test", "Test", "pyme", T, 42L, null, null, List.of(assets));
	}

	private static AssetEntry asset(String code, String function, String cpe, Exposure exposure, MageritLevel c,
			MageritLevel i, MageritLevel a) {
		return new AssetEntry(code, function, "aplicacion", cpe, cpe.split(":")[5], "manual", exposure, c, i, a,
				Criticality.of(c, i, a));
	}

}
