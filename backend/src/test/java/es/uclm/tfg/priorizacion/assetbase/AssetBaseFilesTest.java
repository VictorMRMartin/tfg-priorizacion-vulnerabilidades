package es.uclm.tfg.priorizacion.assetbase;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The asset base files read back exactly as {@link AssetBaseBuilder} writes them. */
class AssetBaseFilesTest {

	@Test
	void aFieldCanHoldCommasAndQuotes() {
		assertThat(AssetBaseFiles.fields(AssetBaseBuilder.csv("Notebook", "Lenovo", "ThinkPad \"X1\", Gen 9", null)))
				.containsExactly("Notebook", "Lenovo", "ThinkPad \"X1\", Gen 9", "");
	}

	@Test
	void readsTheModelsOfEquipmentCsv(@TempDir Path dir) throws IOException {
		Path file = dir.resolve("equipment.csv");
		Files.write(file, List.of(
				AssetBaseBuilder.csv("type", "vendor", "series", "model", "key", "hardware_cpe", "firmware_cpe", "match",
						"source", "cpe_source", "retrieved"),
				AssetBaseBuilder.csv("Server", "Dell", "PowerEdge", "PowerEdge R240", "poweredge_r240",
						"cpe:2.3:h:dell:poweredge_r240", "cpe:2.3:o:dell:poweredge_r240_firmware", "model",
						"linuxhw/DMI Server/Dell/PowerEdge/PowerEdge R240", "NVD CPE dictionary", "2026-12-04"),
				AssetBaseBuilder.csv("Notebook", "Toshiba", "Satellite", "Satellite C55", "satellite_c55", "", "", "",
						"linuxhw/DMI Notebook/Toshiba/Satellite/Satellite C55", "", "2026-12-04")));

		List<AssetBaseFiles.Equipment> equipment = AssetBaseFiles.readEquipment(file);

		assertThat(equipment).containsExactly(
				new AssetBaseFiles.Equipment("Server", "Dell", "PowerEdge R240", "cpe:2.3:h:dell:poweredge_r240",
						"cpe:2.3:o:dell:poweredge_r240_firmware", "linuxhw/DMI Server/Dell/PowerEdge/PowerEdge R240"),
				new AssetBaseFiles.Equipment("Notebook", "Toshiba", "Satellite C55", "", "",
						"linuxhw/DMI Notebook/Toshiba/Satellite/Satellite C55"));
		assertThat(equipment.get(0).hasFirmware()).isTrue();
		assertThat(equipment.get(1).hasFirmware()).isFalse();
	}

	@Test
	void readsEachProductOfSoftwareCsvWithItsReleases(@TempDir Path dir) throws IOException {
		Path file = dir.resolve("software.csv");
		Files.write(file, List.of(
				AssetBaseBuilder.csv("product", "label", "category", "cpe", "release", "release_date", "eol_from",
						"is_eol", "latest", "latest_date", "source", "retrieved"),
				AssetBaseBuilder.csv("ubuntu", "Ubuntu", "os", "cpe:2.3:o:canonical:ubuntu_linux", "24.04",
						"2024-04-25", "2029-05-31", "false", "24.04.5", "2026-09-10", "endoflife.date", "2026-12-04"),
				AssetBaseBuilder.csv("ubuntu", "Ubuntu", "os", "cpe:2.3:o:canonical:ubuntu_linux", "18.04",
						"2018-04-26", "2023-05-31", "true", "18.04.6", "2021-09-17", "endoflife.date", "2026-12-04"),
				AssetBaseBuilder.csv("windows", "Microsoft Windows", "os", "cpe:2.3:o:microsoft:windows", "11-24h2-w",
						"2024-10-01", "2026-10-13", "", "10.0.26100", "", "endoflife.date", "2026-12-04")));

		Map<String, SoftwareProduct> software = AssetBaseFiles.readSoftware(file);

		assertThat(software).containsOnlyKeys("ubuntu", "windows");
		assertThat(software.get("ubuntu").releases()).containsExactly(
				new SoftwareRelease("24.04", LocalDate.of(2024, 4, 25), LocalDate.of(2029, 5, 31), false, "24.04.5",
						LocalDate.of(2026, 9, 10)),
				new SoftwareRelease("18.04", LocalDate.of(2018, 4, 26), LocalDate.of(2023, 5, 31), true, "18.04.6",
						LocalDate.of(2021, 9, 17)));
		assertThat(software.get("windows").releases().getFirst())
				.isEqualTo(new SoftwareRelease("11-24h2-w", LocalDate.of(2024, 10, 1), LocalDate.of(2026, 10, 13), null,
						"10.0.26100", null));
		assertThat(software.get("windows").cpe()).isEqualTo("cpe:2.3:o:microsoft:windows");
	}

}
