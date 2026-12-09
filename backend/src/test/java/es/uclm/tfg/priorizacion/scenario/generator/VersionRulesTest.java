package es.uclm.tfg.priorizacion.scenario.generator;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.LocalDate;
import java.util.List;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

import es.uclm.tfg.priorizacion.assetbase.SoftwareRelease;

/** The three version rules of S1-17, with invented data shaped like the real one. */
class VersionRulesTest {

	private static final LocalDate CUTOFF = LocalDate.of(2025, 5, 1);

	private static final List<CpeEntry> R240 = List.of(
			firmware("2.5.1", "2021-06-22", false),
			firmware("-", "2021-06-22", false),
			firmware("2.17.0", "2024-03-01", true),
			firmware("2.14.1", "2025-01-28", false),
			firmware("2.16.0", "2025-01-28", false),
			firmware("2.18.0", "2026-01-15", false));

	@Test
	void firmwareIsTheHighestVersionNvdKnewOnTheCutoffDate() {
		assertThat(VersionRules.highestKnownAt(R240, CUTOFF)).map(CpeEntry::version).contains("2.16.0");
	}

	@Test
	void firmwareLeavesOutDeprecatedNamesAndNamesWithoutVersion() {
		assertThat(VersionRules.highestKnownAt(R240, LocalDate.of(2024, 6, 1))).map(CpeEntry::version).contains("2.5.1");
		assertThat(VersionRules.highestKnownAt(R240, LocalDate.of(2021, 1, 1))).isEmpty();
	}

	@Test
	void aBranchIsTheNewestOneOutAndSupportedOnTheCutoffDate() {
		List<SoftwareRelease> ubuntu = List.of(
				release("25.04", "2025-04-17", "2026-01-17", "25.04", "2025-04-17"),
				release("24.10", "2024-10-10", "2025-07-10", "24.10", "2024-10-10"),
				release("24.04", "2024-04-25", "2029-05-31", "24.04.5", "2026-09-10"),
				release("22.04", "2022-04-21", "2027-06-01", "22.04.5", "2024-09-12"),
				release("18.04", "2018-04-26", "2023-05-31", "18.04.6", "2021-09-17"));

		assertThat(VersionRules.branchAt(ubuntu, null, CUTOFF)).map(VersionRules.BranchVersion::branch)
				.contains("25.04");
		assertThat(VersionRules.branchAt(ubuntu, Pattern.compile("^\\d[02468]\\.04$"), CUTOFF))
				.map(VersionRules.BranchVersion::branch).contains("24.04");
		assertThat(VersionRules.branchAt(ubuntu, null, LocalDate.of(2024, 1, 1)))
				.map(VersionRules.BranchVersion::branch).contains("22.04");
		assertThat(VersionRules.branchAt(ubuntu.subList(4, 5), null, CUTOFF)).as("18.04 is out of support").isEmpty();
	}

	@Test
	void theVersionIsTheLatestPatchOnlyIfItWasOutOnTheCutoffDate() {
		List<SoftwareRelease> firefox = List.of(
				release("138", "2025-04-29", "2025-05-27", "138.0.4", "2025-05-17"),
				release("137", "2025-04-01", "2025-04-29", "137.0.2", "2025-04-15"));

		VersionRules.BranchVersion before = VersionRules.branchAt(firefox, null, LocalDate.of(2025, 4, 20)).orElseThrow();
		assertThat(before.version()).isEqualTo("137.0.2");
		assertThat(before.exact()).isTrue();

		VersionRules.BranchVersion after = VersionRules.branchAt(firefox, null, CUTOFF).orElseThrow();
		assertThat(after.version()).isEqualTo("138");
		assertThat(after.exact()).isFalse();
	}

	@Test
	void windowsIsTheProductOfItsBranchWithItsBuildNumber() {
		List<SoftwareRelease> windows = List.of(
				release("11-25h2-w", "2025-09-30", "2027-10-12", "10.0.26200", null),
				release("11-24h2-e", "2024-10-01", "2027-10-12", "10.0.26100", null),
				release("11-24h2-w", "2024-10-01", "2026-10-13", "10.0.26100", null),
				release("10-22h2", "2022-10-18", "2025-10-14", "10.0.19045", null));

		VersionRules.BranchVersion version = VersionRules
				.branchAt(windows, Pattern.compile("^11-\\d\\dh\\d-w$"), CUTOFF).orElseThrow();

		assertThat(VersionRules.fill("cpe:2.3:o:microsoft:windows_{branchId}:{build}:*:*:*:*:*:x64:*", version))
				.isEqualTo("cpe:2.3:o:microsoft:windows_11_24h2:10.0.26100:*:*:*:*:*:x64:*");
		assertThat(VersionRules.branchId("11-24h2-e-lts")).isEqualTo("11_24h2");
		assertThat(VersionRules.branchId("10-21h2-iot-lts")).isEqualTo("10_21h2");
		assertThat(VersionRules.branchId("10-22h2")).isEqualTo("10_22h2");
		assertThat(VersionRules.branchId("24.04")).isEqualTo("24.04");
	}

	@Test
	void theTemplateTakesTheBranchOrTheVersion() {
		VersionRules.BranchVersion debian = new VersionRules.BranchVersion("12", "12.10", LocalDate.of(2023, 6, 10),
				LocalDate.of(2025, 3, 15), "12.15");
		assertThat(VersionRules.fill("cpe:2.3:o:debian:debian_linux:{branch}.0:*:*:*:*:*:*:*", debian))
				.isEqualTo("cpe:2.3:o:debian:debian_linux:12.0:*:*:*:*:*:*:*");
		assertThat(VersionRules.fill("cpe:2.3:a:mozilla:firefox:{version}:*:*:*:*:*:*:*", debian))
				.isEqualTo("cpe:2.3:a:mozilla:firefox:12.10:*:*:*:*:*:*:*");
	}

	private static CpeEntry firmware(String version, String created, boolean deprecated) {
		return CpeEntry.of("cpe:2.3:o:dell:poweredge_r240_firmware:" + version + ":*:*:*:*:*:*:*",
				LocalDate.parse(created), deprecated);
	}

	private static SoftwareRelease release(String name, String date, String eol, String latest, String latestDate) {
		return new SoftwareRelease(name, LocalDate.parse(date), LocalDate.parse(eol), null, latest,
				latestDate == null ? null : LocalDate.parse(latestDate));
	}

}
