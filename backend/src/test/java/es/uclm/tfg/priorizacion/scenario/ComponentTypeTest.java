package es.uclm.tfg.priorizacion.scenario;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;

/** The type of a component comes from the part of its CPE: a, o or h. */
class ComponentTypeTest {

	@Test
	void applicationOperatingSystemOrFirmwareAndHardware() {
		assertThat(ComponentType.fromCpe("cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*"))
				.isEqualTo(ComponentType.APPLICATION);
		assertThat(ComponentType.fromCpe("cpe:2.3:o:canonical:ubuntu_linux:22.04:*:*:*:lts:*:*:*"))
				.isEqualTo(ComponentType.OS_FIRMWARE);
		assertThat(ComponentType.fromCpe("cpe:2.3:o:dell:poweredge_r240_firmware:2.16.0:*:*:*:*:*:*:*"))
				.isEqualTo(ComponentType.OS_FIRMWARE);
		assertThat(ComponentType.fromCpe("cpe:2.3:h:dell:poweredge_r240:-:*:*:*:*:*:*:*"))
				.isEqualTo(ComponentType.HARDWARE);
	}

	@Test
	void somethingThatIsNotACpe23NameIsRejected() {
		assertThatThrownBy(() -> ComponentType.fromCpe("apache http_server 2.4.58"))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("apache http_server 2.4.58");
		assertThatThrownBy(() -> ComponentType.fromCpe("cpe:2.3:x:apache:http_server:2.4.58:*:*:*:*:*:*:*"))
				.isInstanceOf(IllegalArgumentException.class);
	}

}
