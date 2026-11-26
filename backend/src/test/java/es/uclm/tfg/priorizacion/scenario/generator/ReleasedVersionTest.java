package es.uclm.tfg.priorizacion.scenario.generator;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.LocalDate;
import java.util.List;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

class ReleasedVersionTest {

	private static final LocalDate DAY = LocalDate.of(2025, 1, 1);

	@Test
	void readsOpenSshTagsWithTheirUpdate() {
		Pattern p = Pattern.compile("^V_(?<v>\\d+_\\d+)_(?<u>P\\d+)$");
		ReleasedVersion r = ReleasedVersion.fromTag("V_10_0_P2", DAY, p, "git:x").orElseThrow();
		assertThat(r.version()).isEqualTo("10.0");
		assertThat(r.update()).isEqualTo("p2");
		assertThat(r.label()).isEqualTo("10.0p2");
	}

	@Test
	void readsPostgresTagsAndSkipsOtherTags() {
		Pattern p = Pattern.compile("^REL_?(?<v>\\d+(_\\d+)+)$");
		assertThat(ReleasedVersion.fromTag("REL_17_4", DAY, p, "git:x").orElseThrow().version()).isEqualTo("17.4");
		assertThat(ReleasedVersion.fromTag("REL9_6_24", DAY, p, "git:x").orElseThrow().version()).isEqualTo("9.6.24");
		assertThat(ReleasedVersion.fromTag("REL_17_RC1", DAY, p, "git:x")).isEmpty();
	}

	@Test
	void ordersVersionsByTheirNumbers() {
		assertThat(ReleasedVersion.compareNatural("2.4.63", "2.4.9")).isPositive();
		assertThat(ReleasedVersion.compareNatural("10.0", "9.9")).isPositive();
		assertThat(ReleasedVersion.compareNatural("17.4", "9.6.24")).isPositive();
		assertThat(ReleasedVersion.compareNatural("", "p1")).isNegative();
		assertThat(ReleasedVersion.compareNatural("p2", "p1")).isPositive();
	}

	@Test
	void theRuleTakesTheHighestVersionReleasedUpToTheCutoff() {
		List<ReleasedVersion> releases = List.of(
				release("2.4.62", "2024-07-17"),
				release("2.4.63", "2025-01-23"),
				release("2.4.64", "2025-07-10"),
				release("2.2.34", "2025-02-01"));
		assertThat(ReleasedVersion.highestUpTo(releases, LocalDate.of(2025, 5, 1)).orElseThrow().version())
				.isEqualTo("2.4.63");
		assertThat(ReleasedVersion.highestUpTo(releases, LocalDate.of(2024, 1, 1))).isEmpty();
	}

	private static ReleasedVersion release(String version, String date) {
		return new ReleasedVersion(version, "", LocalDate.parse(date), version, "git:x");
	}

}
