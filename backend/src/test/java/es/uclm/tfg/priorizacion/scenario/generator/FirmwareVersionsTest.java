package es.uclm.tfg.priorizacion.scenario.generator;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import tools.jackson.databind.json.JsonMapper;

class FirmwareVersionsTest {

	@Test
	void readsTheFirmwareVersionsOfTheSavedPagesOfItsVendor(@TempDir Path dir) throws IOException {
		Files.writeString(dir.resolve("dell_o_0.json"), page(
				entry("cpe:2.3:o:dell:poweredge_r240_firmware:2.16.0:*:*:*:*:*:*:*", "2025-01-28T17:30:06.587", false),
				entry("cpe:2.3:o:dell:poweredge_r240_firmware:2.5.1:*:*:*:*:*:*:*", "2021-06-22T12:50:32.100", true),
				entry("cpe:2.3:o:dell:poweredge_r340_firmware:2.9.0:*:*:*:*:*:*:*", "2023-02-01T10:00:00", false)));
		Files.writeString(dir.resolve("dell_h_0.json"), page(
				entry("cpe:2.3:h:dell:poweredge_r240:-:*:*:*:*:*:*:*", "2021-06-22T12:50:32.100", false)));

		FirmwareVersions versions = new FirmwareVersions(dir, new JsonMapper());

		assertThat(versions.of("cpe:2.3:o:dell:poweredge_r240_firmware")).containsExactlyInAnyOrder(
				new CpeEntry("cpe:2.3:o:dell:poweredge_r240_firmware:2.16.0:*:*:*:*:*:*:*", "2.16.0",
						LocalDate.of(2025, 1, 28), false),
				new CpeEntry("cpe:2.3:o:dell:poweredge_r240_firmware:2.5.1:*:*:*:*:*:*:*", "2.5.1",
						LocalDate.of(2021, 6, 22), true));
		assertThat(versions.of("cpe:2.3:o:dell:poweredge_r440_firmware")).isEmpty();
		assertThat(versions.of("cpe:2.3:o:hp:proliant_firmware")).as("no pages of that vendor").isEmpty();
	}

	private static String page(String... entries) {
		return "{\"resultsPerPage\":" + entries.length + ",\"products\":[" + String.join(",", entries) + "]}";
	}

	private static String entry(String cpeName, String created, boolean deprecated) {
		return "{\"cpe\":{\"deprecated\":" + deprecated + ",\"cpeName\":\"" + cpeName + "\",\"created\":\"" + created
				+ "\"}}";
	}

}
