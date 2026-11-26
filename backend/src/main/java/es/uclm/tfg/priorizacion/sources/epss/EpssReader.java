package es.uclm.tfg.priorizacion.sources.epss;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.UncheckedIOException;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;
import java.util.zip.GZIPInputStream;

import org.springframework.stereotype.Component;

import es.uclm.tfg.priorizacion.config.AppProperties;
import es.uclm.tfg.priorizacion.sources.FileDownloader;
import es.uclm.tfg.priorizacion.vulnerability.EpssScore;

/** Reads the daily EPSS CSV. */
@Component
public class EpssReader {

	private static final String HEADER = "cve,epss,percentile";

	private final AppProperties properties;
	private final FileDownloader downloader;

	public EpssReader(AppProperties properties, FileDownloader downloader) {
		this.properties = properties;
		this.downloader = downloader;
	}

	/**
	 * The scores of one day, as {dataDir}/epss/epss_scores-YYYY-MM-DD.csv.gz, downloaded from
	 * {app.epss.base-url} if it isn't there. A past day's file never changes, so it is downloaded once.
	 */
	public Path download(LocalDate day) {
		String name = "epss_scores-" + day + ".csv.gz";
		return downloader.download(properties.epss().baseUrl() + "/" + name,
				properties.dataPath().resolve("epss").resolve(name));
	}

	/**
	 * Reads a .csv.gz and keeps the rows whose CVE passes keepCve (the file has ~300,000 rows; we
	 * usually want a few). The file looks like:
	 * <pre>
	 * #model_version:v2025.03.14,score_date:2026-05-01T12:55:00Z
	 * cve,epss,percentile
	 * CVE-1999-0001,0.0119,0.78921
	 * </pre>
	 */
	public List<EpssScore> read(Path csvGz, Predicate<String> keepCve) {
		try (BufferedReader reader = new BufferedReader(new InputStreamReader(
				new GZIPInputStream(Files.newInputStream(csvGz)), StandardCharsets.UTF_8))) {
			Map<String, String> info = parseInfoLine(reader.readLine(), csvGz);
			String modelVersion = info.get("model_version");
			LocalDate scoreDate = LocalDate.parse(info.get("score_date").substring(0, 10));

			String header = reader.readLine();
			if (!HEADER.equals(header)) {
				throw new IllegalStateException("Unexpected EPSS header in " + csvGz + ": " + header);
			}

			List<EpssScore> scores = new ArrayList<>();
			String line;
			while ((line = reader.readLine()) != null) {
				String[] fields = line.split(",");
				if (fields.length == 3 && keepCve.test(fields[0])) {
					scores.add(new EpssScore(fields[0], scoreDate, new BigDecimal(fields[1]),
							new BigDecimal(fields[2]), modelVersion));
				}
			}
			return scores;
		} catch (IOException e) {
			throw new UncheckedIOException("Could not read " + csvGz, e);
		}
	}

	/** "#model_version:v2025.03.14,score_date:2026-05-01T12:55:00Z" -> {model_version=..., score_date=...} */
	private static Map<String, String> parseInfoLine(String line, Path file) {
		if (line == null || !line.startsWith("#")) {
			throw new IllegalStateException("EPSS file without the #model_version line: " + file);
		}
		Map<String, String> info = new HashMap<>();
		for (String pair : line.substring(1).split(",")) {
			String[] keyValue = pair.split(":", 2);
			if (keyValue.length == 2) {
				info.put(keyValue[0].trim(), keyValue[1].trim());
			}
		}
		if (!info.containsKey("score_date")) {
			throw new IllegalStateException("EPSS file without score_date: " + file);
		}
		return info;
	}

}
