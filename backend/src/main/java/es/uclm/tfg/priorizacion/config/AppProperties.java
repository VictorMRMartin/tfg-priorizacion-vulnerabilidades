package es.uclm.tfg.priorizacion.config;

import java.nio.file.Path;
import java.time.Duration;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * The app.* settings in application.properties.
 * The folders are read as text and turned into a Path here: when the app runs as a web server, Spring would
 * otherwise read "../data" as a resource of the web app and fail.
 */
@ConfigurationProperties(prefix = "app")
public record AppProperties(String dataDir, String scenariosDir, Nvd nvd, Epss epss, Kev kev) {

	/** Folder for downloads and outputs (relative to where the app runs, backend/). */
	public Path dataPath() {
		return Path.of(dataDir);
	}

	public Path scenariosPath() {
		return Path.of(scenariosDir);
	}

	public record Nvd(String baseUrl, String apiKey, Duration delay) {
	}

	/** Daily files are {baseUrl}/epss_scores-YYYY-MM-DD.csv.gz */
	public record Epss(String baseUrl) {
	}

	public record Kev(String url) {
	}

}
