package es.uclm.tfg.priorizacion.assetbase;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

import es.uclm.tfg.priorizacion.config.AppProperties;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Lists the computer models of https://github.com/linuxhw/DMI (folders Type/Vendor/Series/Model, one probe file per
 * real machine inside) through the GitHub trees API, without cloning the repository (about 330 MB).
 * Every answer is saved under data/raw/linuxhw/&lt;date&gt;/ (_root.json and trees/&lt;sha&gt;.json) and read from
 * there the next time.
 */
@Component
public class LinuxHwListing {

	private static final Logger log = LoggerFactory.getLogger(LinuxHwListing.class);

	/** Types and vendors to list: the ones a company buys and NVD knows. */
	static final Map<String, List<String>> PLAN = new LinkedHashMap<>();

	static {
		PLAN.put("Notebook", List.of("Dell", "Hewlett-Packard", "Lenovo", "ASUSTek Computer", "Acer", "Apple", "Fujitsu",
				"Toshiba", "Samsung Electronics", "MSI", "HUAWEI"));
		PLAN.put("Desktop", List.of("Dell", "Hewlett-Packard", "Lenovo", "ASUSTek Computer", "Acer", "Fujitsu", "Intel",
				"Gigabyte Technology", "MSI", "Supermicro", "HPE", "Apple"));
		PLAN.put("Server", List.of("Dell", "HPE", "Hewlett-Packard", "Lenovo", "Supermicro", "Fujitsu", "Cisco Systems",
				"Inspur", "Huawei", "Gigabyte Technology", "Intel", "ASUSTek Computer"));
		PLAN.put("Mini Pc", List.of("Dell", "Hewlett-Packard", "Lenovo", "Intel", "ASUSTek Computer", "Apple"));
		PLAN.put("All In One", List.of("Dell", "Hewlett-Packard", "Lenovo", "Apple", "ASUSTek Computer", "Acer"));
	}

	private final AppProperties properties;
	private final JsonMapper jsonMapper;
	private final RestClient restClient;

	private int requests;

	public LinuxHwListing(AppProperties properties, JsonMapper jsonMapper) {
		this.properties = properties;
		this.jsonMapper = jsonMapper;
		this.restClient = RestClient.builder()
				.baseUrl(properties.assetBase().githubApiUrl())
				.defaultHeader("Accept", "application/vnd.github+json")
				.build();
	}

	/** Every model of the planned types and vendors; rawDir holds (or will hold) the saved answers. */
	public List<LinuxHwModel> models(Path rawDir) {
		requests = 0;
		List<LinuxHwModel> models = new ArrayList<>();
		JsonNode root = savedTree(rawDir.resolve("_root.json"), "HEAD");
		for (Map.Entry<String, List<String>> plan : PLAN.entrySet()) {
			String type = plan.getKey();
			String typeSha = sha(root, type);
			if (typeSha == null) {
				log.warn("linuxhw has no {} folder", type);
				continue;
			}
			JsonNode typeTree = tree(rawDir, typeSha);
			for (String vendor : plan.getValue()) {
				String vendorSha = sha(typeTree, vendor);
				if (vendorSha == null) {
					log.warn("linuxhw has no {}/{} folder", type, vendor);
					continue;
				}
				JsonNode seriesTree = tree(rawDir, vendorSha);
				int before = models.size();
				for (JsonNode series : folders(seriesTree)) {
					String seriesName = series.path("path").asString();
					JsonNode modelTree = tree(rawDir, series.path("sha").asString());
					for (JsonNode model : folders(modelTree)) {
						models.add(new LinuxHwModel(type, vendor, seriesName, model.path("path").asString()));
					}
				}
				log.info("linuxhw {}/{}: {} models", type, vendor, models.size() - before);
			}
		}
		log.info("linuxhw: {} models, {} requests to GitHub", models.size(), requests);
		return models;
	}

	/**
	 * A folder listing, saved as trees/{sha}.json: the sha names the folder's exact content, so two folders whose
	 * names differ only in case ("PRO" and "Pro", the same file name on Windows) never overwrite each other.
	 */
	private JsonNode tree(Path rawDir, String sha) {
		return savedTree(rawDir.resolve("trees").resolve(sha + ".json"), sha);
	}

	/** The saved listing in file, or GET /repos/linuxhw/DMI/git/trees/{sha}, saved there. */
	private JsonNode savedTree(Path file, String sha) {
		try {
			if (Files.exists(file)) {
				// Files saved by other tools may start with a byte order mark
				return jsonMapper.readTree(Files.readString(file, StandardCharsets.UTF_8).replaceFirst("^﻿", ""));
			}
			if (requests == 0 && !properties.assetBase().hasGithubToken()) {
				log.warn("No GITHUB_TOKEN: GitHub allows 60 requests per hour without one");
			}
			String body = restClient.get()
					.uri("/repos/linuxhw/DMI/git/trees/{sha}", sha)
					.headers(headers -> {
						if (properties.assetBase().hasGithubToken()) {
							headers.setBearerAuth(properties.assetBase().githubToken());
						}
					})
					.retrieve()
					.body(String.class);
			requests++;
			Files.createDirectories(file.getParent());
			Files.writeString(file, body, StandardCharsets.UTF_8);
			return jsonMapper.readTree(body);
		} catch (IOException e) {
			throw new UncheckedIOException("Could not read or save " + file, e);
		}
	}

	private static String sha(JsonNode tree, String name) {
		for (JsonNode entry : tree.path("tree")) {
			if (name.equals(entry.path("path").asString())) {
				return entry.path("sha").asString();
			}
		}
		return null;
	}

	private static List<JsonNode> folders(JsonNode tree) {
		List<JsonNode> folders = new ArrayList<>();
		for (JsonNode entry : tree.path("tree")) {
			if ("tree".equals(entry.path("type").asString())) {
				folders.add(entry);
			}
		}
		if (tree.path("truncated").asBoolean()) {
			log.warn("GitHub truncated a tree listing; some models are missing");
		}
		return folders;
	}

}
