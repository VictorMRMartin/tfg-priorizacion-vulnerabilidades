package es.uclm.tfg.priorizacion.scenario.generator;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;

import org.junit.jupiter.api.Test;

class CpeNamesTest {

	@Test
	void withoutUpdateLeavesOutReleaseCandidates() {
		List<String> names = List.of("cpe:2.3:a:php:php:8.4.6:rc1:*:*:*:*:*:*", "cpe:2.3:a:php:php:8.4.6:-:*:*:*:*:*:*");
		assertThat(CpeNames.choose(names, "8.4.6", "")).contains("cpe:2.3:a:php:php:8.4.6:-:*:*:*:*:*:*");
	}

	@Test
	void withUpdateTakesThatUpdate() {
		List<String> names = List.of("cpe:2.3:a:openbsd:openssh:10.0:-:*:*:*:*:*:*",
				"cpe:2.3:a:openbsd:openssh:10.0:p2:*:*:*:*:*:*");
		assertThat(CpeNames.choose(names, "10.0", "p2")).contains("cpe:2.3:a:openbsd:openssh:10.0:p2:*:*:*:*:*:*");
	}

	@Test
	void leavesOutOtherEditions() {
		List<String> names = List.of("cpe:2.3:a:nextcloud:nextcloud_server:31.0.4:-:*:*:enterprise:*:*:*",
				"cpe:2.3:a:nextcloud:nextcloud_server:31.0.4:-:*:*:-:*:*:*");
		assertThat(CpeNames.choose(names, "31.0.4", ""))
				.contains("cpe:2.3:a:nextcloud:nextcloud_server:31.0.4:-:*:*:-:*:*:*");
	}

	@Test
	void buildsTheNameWhenTheDictionaryLacksIt() {
		assertThat(CpeNames.choose(List.of(), "6.0.1", "")).isEmpty();
		assertThat(CpeNames.build("cpe:2.3:a:strongswan:strongswan", "6.0.1", ""))
				.isEqualTo("cpe:2.3:a:strongswan:strongswan:6.0.1:*:*:*:*:*:*:*");
	}

}
