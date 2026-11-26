package es.uclm.tfg.priorizacion.evaluation;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/** Writes the proof-of-concept rows as a CSV that opens in Excel or LibreOffice. */
final class PocCsv {

	static final String HEADER = "asset,business_function,exposure,criticality,cve,published,cvss,cvss_version,"
			+ "cvss_source,epss,percentile,kev_date_added,kev_at_t,kev_after_t";

	private PocCsv() {
	}

	static void write(Path file, List<PocRow> rows) {
		List<String> lines = new ArrayList<>();
		lines.add(HEADER);
		for (PocRow row : rows) {
			lines.add(line(row));
		}
		try {
			Files.createDirectories(file.getParent());
			Files.write(file, lines);
		} catch (IOException e) {
			throw new UncheckedIOException("Could not write " + file, e);
		}
	}

	static String line(PocRow row) {
		return Stream.of(row.asset(), row.businessFunction(), row.exposure(), row.criticality(), row.cve(),
				row.published(), plain(row.cvss()), row.cvssVersion(), row.cvssSource(), plain(row.epss()),
				plain(row.percentile()), row.kevDateAdded(), row.kevAtT(), row.kevAfterT())
				.map(PocCsv::field)
				.collect(Collectors.joining(","));
	}

	private static Object plain(java.math.BigDecimal number) {
		return number == null ? null : number.toPlainString();
	}

	/** Empty for null; quoted (with "" inside) when the value has a comma, a quote or a line break. */
	static String field(Object value) {
		String text = Objects.toString(value, "");
		if (text.contains(",") || text.contains("\"") || text.contains("\n")) {
			return "\"" + text.replace("\"", "\"\"") + "\"";
		}
		return text;
	}

}
