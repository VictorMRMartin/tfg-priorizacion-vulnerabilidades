package es.uclm.tfg.priorizacion.config;

import java.nio.file.Path;
import java.time.Duration;
import java.time.LocalDate;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * The app.* settings in application.properties.
 * The folders are read as text and turned into a Path here: when the app runs as a web server, Spring would
 * otherwise read "../data" as a resource of the web app and fail.
 */
@ConfigurationProperties(prefix = "app")
public record AppProperties(String dataDir, String scenariosDir, Nvd nvd, Epss epss, Kev kev, AssetBase assetBase) {

	/** Folder for downloads and outputs (relative to where the app runs, backend/). */
	public Path dataPath() {
		return Path.of(dataDir);
	}

	public Path scenariosPath() {
		return Path.of(scenariosDir);
	}

	/**
	 * NVD API settings. delay is the pause between requests without an API key, delayWithKey the pause with one;
	 * application.properties explains both values. snapshot is the day whose saved answers are reused (null = today).
	 */
	public record Nvd(String baseUrl, String apiKey, Duration delay, Duration delayWithKey, LocalDate snapshot) {

		/**
		 * The day of the NVD answers to use: they are saved in data/raw/nvd/&lt;day&gt;/ and asked again only if
		 * missing, so the same catalogue loaded with the same day always gets the same CVEs (RNF-01).
		 */
		public LocalDate snapshotDate() {
			return snapshot != null ? snapshot : LocalDate.now();
		}

		/** True when an API key is set (NVD_API_KEY environment variable). */
		public boolean hasApiKey() {
			return apiKey != null && !apiKey.isBlank();
		}

		/** The pause to keep between two requests: shorter with an API key, as NVD allows more requests. */
		public Duration requestDelay() {
			return hasApiKey() ? delayWithKey : delay;
		}
	}

	/** Daily files are {baseUrl}/epss_scores-YYYY-MM-DD.csv.gz */
	public record Epss(String baseUrl) {
	}

	public record Kev(String url) {
	}

	/**
	 * Sources of the asset base: the GitHub API (to list the linuxhw/DMI folders; githubToken is optional and only
	 * needed when the listing isn't saved yet) and the endoflife.date products file.
	 */
	public record AssetBase(String githubApiUrl, String githubToken, String endoflifeUrl) {

		public boolean hasGithubToken() {
			return githubToken != null && !githubToken.isBlank();
		}
	}

}
