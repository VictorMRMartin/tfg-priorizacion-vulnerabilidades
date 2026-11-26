package es.uclm.tfg.priorizacion.sources.epss;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.io.OutputStream;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.List;
import java.util.Set;
import java.util.zip.GZIPOutputStream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import es.uclm.tfg.priorizacion.vulnerability.EpssScore;

/** Reads a small .csv.gz written like the real daily file (first lines copied from epss_scores-2026-05-01). */
class EpssReaderTest {

	@TempDir
	Path folder;

	private final EpssReader reader = new EpssReader(null, null);

	@Test
	void readsOnlyTheWantedCvesWithDateAndModelFromTheFirstLine() throws IOException {
		Path file = gzip("""
				#model_version:v2025.03.14,score_date:2026-05-01T12:55:00Z
				cve,epss,percentile
				CVE-1999-0001,0.0119,0.78921
				CVE-2024-38475,0.93779,0.99858
				CVE-2025-23048,0.00034,0.09754
				""");

		List<EpssScore> scores = reader.read(file, Set.of("CVE-2024-38475", "CVE-2025-23048")::contains);

		assertThat(scores).hasSize(2);
		EpssScore first = scores.getFirst();
		assertThat(first.getId().cveId()).isEqualTo("CVE-2024-38475");
		assertThat(first.getId().scoreDate()).isEqualTo(LocalDate.of(2026, 5, 1));
		assertThat(first.getEpss()).isEqualByComparingTo(new BigDecimal("0.93779"));
		assertThat(first.getPercentile()).isEqualByComparingTo(new BigDecimal("0.99858"));
		assertThat(first.getModelVersion()).isEqualTo("v2025.03.14");
	}

	@Test
	void readsScientificNotation() throws IOException {
		Path file = gzip("""
				#model_version:v2025.03.14,score_date:2026-05-01T12:55:00Z
				cve,epss,percentile
				CVE-2026-0001,1e-05,0.00012
				""");

		assertThat(reader.read(file, cve -> true).getFirst().getEpss())
				.isEqualByComparingTo(new BigDecimal("0.00001"));
	}

	@Test
	void failsWithoutTheModelVersionLine() throws IOException {
		Path file = gzip("""
				cve,epss,percentile
				CVE-1999-0001,0.0119,0.78921
				""");

		assertThatThrownBy(() -> reader.read(file, cve -> true)).isInstanceOf(IllegalStateException.class);
	}

	private Path gzip(String content) throws IOException {
		Path file = folder.resolve("epss.csv.gz");
		try (OutputStream out = new GZIPOutputStream(Files.newOutputStream(file))) {
			out.write(content.getBytes(StandardCharsets.UTF_8));
		}
		return file;
	}

}
