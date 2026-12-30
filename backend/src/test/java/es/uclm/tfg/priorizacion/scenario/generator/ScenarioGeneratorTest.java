package es.uclm.tfg.priorizacion.scenario.generator;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Path;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.stream.IntStream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ScenarioGeneratorTest {

	/** Seed 42 with the candidate counts of the pyme template gives the draw used for the example scenario. */
	@Test
	void theSameSeedAlwaysDrawsTheSameProducts() {
		int[] counts = { 2, 2, 1, 3, 2, 1, 1, 2, 2, 1, 2 };
		assertThat(draw(42, counts)).containsExactly(1, 0, 0, 2, 0, 0, 0, 1, 1, 0, 1);
		assertThat(draw(42, counts)).isEqualTo(draw(42, counts));
		assertThat(draw(7, counts)).isNotEqualTo(draw(42, counts));
	}

	@Test
	void versionFilesKeepEveryField(@TempDir Path dir) {
		Path file = dir.resolve("versions").resolve("openbsd_openssh.csv");
		List<ReleasedVersion> releases = List.of(
				new ReleasedVersion("10.0", "p2", LocalDate.of(2025, 4, 10), "V_10_0_P2", "git:https://example.org/ssh"),
				new ReleasedVersion("2.4.63", "", LocalDate.of(2025, 1, 23), "2.4.63", "git:https://example.org/h"));
		GitReleases.writeCsv(file, releases);
		assertThat(GitReleases.readCsv(file)).isEqualTo(releases);
	}

	/** Index of the candidate drawn for each function, in order. */
	private static List<Integer> draw(long seed, int[] counts) {
		Random random = new Random(seed);
		List<Integer> picks = new ArrayList<>();
		for (int count : counts) {
			List<FunctionCatalog.Candidate> candidates = IntStream.range(0, count)
					.mapToObj(k -> new FunctionCatalog.Candidate(null, "c" + k, null, null, null))
					.toList();
			picks.add(candidates.indexOf(ScenarioGenerator.pick(candidates, random)));
		}
		return picks;
	}

}
