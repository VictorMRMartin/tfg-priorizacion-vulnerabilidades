package es.uclm.tfg.priorizacion.sources.kev;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;

import org.springframework.stereotype.Component;

import es.uclm.tfg.priorizacion.config.AppProperties;
import es.uclm.tfg.priorizacion.sources.FileDownloader;
import es.uclm.tfg.priorizacion.vulnerability.KevEntry;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** Reads the CISA Known Exploited Vulnerabilities catalog. */
@Component
public class KevReader {

	private final AppProperties properties;
	private final JsonMapper jsonMapper;
	private final FileDownloader downloader;

	public KevReader(AppProperties properties, JsonMapper jsonMapper, FileDownloader downloader) {
		this.properties = properties;
		this.jsonMapper = jsonMapper;
		this.downloader = downloader;
	}

	/**
	 * Today's catalog, saved as {dataDir}/kev/known_exploited_vulnerabilities-YYYY-MM-DD.json (one file per
	 * day it was downloaded). CISA adds entries every few days, so the date in the name says which copy a run used.
	 */
	public Path download() {
		Path target = properties.dataPath().resolve("kev")
				.resolve("known_exploited_vulnerabilities-" + LocalDate.now() + ".json");
		return downloader.download(properties.kev().url(), target);
	}

	/**
	 * One entry per item of "vulnerabilities":
	 * {"cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded": "2025-05-01", "dueDate",
	 * "knownRansomwareCampaignUse": "Known" | "Unknown", ...}
	 */
	public List<KevEntry> read(Path json) {
		JsonNode root;
		try {
			root = jsonMapper.readTree(Files.readString(json));
		} catch (IOException e) {
			throw new UncheckedIOException("Could not read " + json, e);
		}
		List<KevEntry> entries = new ArrayList<>();
		for (JsonNode item : root.path("vulnerabilities")) {
			entries.add(new KevEntry(
					item.path("cveID").asString(),
					LocalDate.parse(item.path("dateAdded").asString()),
					text(item, "vendorProject"),
					text(item, "product"),
					text(item, "vulnerabilityName"),
					item.hasNonNull("dueDate") ? LocalDate.parse(item.get("dueDate").asString()) : null,
					text(item, "knownRansomwareCampaignUse")));
		}
		return entries;
	}

	private static String text(JsonNode item, String field) {
		return item.hasNonNull(field) ? item.get(field).asString() : null;
	}

}
