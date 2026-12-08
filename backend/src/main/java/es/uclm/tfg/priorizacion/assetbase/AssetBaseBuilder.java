package es.uclm.tfg.priorizacion.assetbase;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import es.uclm.tfg.priorizacion.config.AppProperties;
import es.uclm.tfg.priorizacion.sources.FileDownloader;
import es.uclm.tfg.priorizacion.sources.nvd.NvdClient;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Builds the asset base (S1-16, RF-34): computers from linuxhw joined to their hardware and firmware CPE in the NVD
 * dictionary, and operating systems and programs with their releases and CPE from endoflife.date. Raw answers go to
 * data/raw/ (RNF-01) and NVD is asked at its pace (RNF-03). Writes data/asset-base/&lt;date&gt;/:
 * <ul>
 * <li>equipment.csv: one row per model found in NVD, with its CPE, whether NVD had the model or only its family,
 * source and date;</li>
 * <li>software.csv: one row per release of each endoflife.date product;</li>
 * <li>report.csv: models listed, found as hardware, found with firmware and found only by family, per type and
 * vendor.</li>
 * </ul>
 */
@Component
public class AssetBaseBuilder {

	private static final Logger log = LoggerFactory.getLogger(AssetBaseBuilder.class);

	private static final int CPE_PAGE_SIZE = 10000;

	/** linuxhw vendor (lowercase) to its NVD vendors, in the order they are tried. */
	static final Map<String, List<String>> NVD_VENDORS = Map.ofEntries(
			Map.entry("dell", List.of("dell")),
			Map.entry("hewlett-packard", List.of("hp", "hpe")),
			Map.entry("hpe", List.of("hpe")),
			Map.entry("lenovo", List.of("lenovo")),
			Map.entry("asustek computer", List.of("asus")),
			Map.entry("acer", List.of("acer")),
			Map.entry("apple", List.of("apple")),
			Map.entry("fujitsu", List.of("fujitsu")),
			Map.entry("toshiba", List.of("toshiba", "dynabook")),
			Map.entry("samsung electronics", List.of("samsung")),
			Map.entry("msi", List.of("msi")),
			Map.entry("huawei", List.of("huawei")),
			Map.entry("intel", List.of("intel")),
			Map.entry("gigabyte technology", List.of("gigabyte")),
			Map.entry("supermicro", List.of("supermicro")),
			Map.entry("cisco systems", List.of("cisco")),
			Map.entry("inspur", List.of("inspur")));

	private final AppProperties properties;
	private final JsonMapper jsonMapper;
	private final NvdClient nvd;
	private final LinuxHwListing linuxHw;
	private final FileDownloader downloader;

	public AssetBaseBuilder(AppProperties properties, JsonMapper jsonMapper, NvdClient nvd, LinuxHwListing linuxHw,
			FileDownloader downloader) {
		this.properties = properties;
		this.jsonMapper = jsonMapper;
		this.nvd = nvd;
		this.linuxHw = linuxHw;
		this.downloader = downloader;
	}

	/** Builds the base with the sources as they are on this date (saved answers of that date are reused). */
	public void build(LocalDate date) {
		Path raw = properties.dataPath().resolve("raw");
		Path out = properties.dataPath().resolve("asset-base").resolve(date.toString());

		List<LinuxHwModel> models = linuxHw.models(raw.resolve("linuxhw").resolve(date.toString()));
		CpeDictionary dictionary = cpeDictionary(raw.resolve("nvd-cpe").resolve(date.toString()));
		List<SoftwareProduct> software = software(raw.resolve("endoflife").resolve("products-full_" + date + ".json"));

		HardwareMatcher matcher = new HardwareMatcher(dictionary);
		List<String> equipment = new ArrayList<>();
		equipment.add(csv("type", "vendor", "series", "model", "key", "hardware_cpe", "firmware_cpe", "match",
				"source", "cpe_source", "retrieved"));
		Map<String, int[]> report = new LinkedHashMap<>();
		Set<String> firmware = new HashSet<>();
		int withHardware = 0;
		int withFirmware = 0;
		int byFamily = 0;
		for (LinuxHwModel model : models) {
			int[] counts = report.computeIfAbsent(model.type() + "\t" + model.vendor(), k -> new int[4]);
			counts[0]++;
			List<String> vendors = NVD_VENDORS.get(model.vendor().toLowerCase(Locale.ROOT));
			Optional<HardwareMatch> found = vendors == null ? Optional.empty()
					: matcher.match(vendors, model.series(), model.model());
			if (found.isEmpty()) {
				continue;
			}
			HardwareMatch match = found.get();
			if (match.hardwareCpe() != null) {
				counts[1]++;
				withHardware++;
			}
			if (match.firmwareCpe() != null) {
				counts[2]++;
				withFirmware++;
				firmware.add(match.firmwareCpe());
			}
			if (match.family()) {
				counts[3]++;
				byFamily++;
			}
			equipment.add(csv(model.type(), model.vendor(), model.series(), model.model(), match.key(),
					match.hardwareCpe(), match.firmwareCpe(), match.family() ? "family" : "model",
					"linuxhw/DMI " + model.path(), "NVD CPE dictionary", date.toString()));
		}
		write(out.resolve("equipment.csv"), equipment);
		write(out.resolve("report.csv"), reportLines(report));
		writeSoftware(out.resolve("software.csv"), software, date);

		long softwareWithCpe = software.stream().filter(p -> p.cpe() != null).count();
		log.info("Asset base {}: {} models listed, {} with a hardware CPE, {} with a firmware CPE ({} distinct "
				+ "firmware), {} found only by their family; {} products from endoflife.date, {} with a CPE. "
				+ "Written to {}", date, models.size(), withHardware, withFirmware, firmware.size(), byFamily,
				software.size(), softwareWithCpe, out.toAbsolutePath().normalize());
	}

	/** Hardware ("h") and firmware ("o") names of every NVD vendor we may need, a page of 10000 at a time. */
	private CpeDictionary cpeDictionary(Path rawDir) {
		CpeDictionary dictionary = new CpeDictionary();
		Set<String> vendors = new LinkedHashSet<>();
		NVD_VENDORS.values().forEach(vendors::addAll);
		for (String vendor : vendors) {
			for (String part : List.of("h", "o")) {
				int start = 0;
				int total;
				do {
					Path file = rawDir.resolve(vendor + "_" + part + "_" + start + ".json");
					JsonNode page = cpePage(file, "cpe:2.3:" + part + ":" + vendor, start);
					for (JsonNode product : page.path("products")) {
						JsonNode cpe = product.path("cpe");
						if (!cpe.path("deprecated").asBoolean()) {
							dictionary.add(cpe.path("cpeName").asString());
						}
					}
					total = page.path("totalResults").asInt();
					start += CPE_PAGE_SIZE;
				} while (start < total);
				log.info("NVD CPE {} {}: {} products", vendor, part, dictionary.count(part, vendor));
			}
		}
		return dictionary;
	}

	private JsonNode cpePage(Path file, String matchString, int start) {
		try {
			if (Files.exists(file)) {
				return jsonMapper.readTree(Files.readString(file, StandardCharsets.UTF_8).replaceFirst("^﻿", ""));
			}
			String body = nvd.findCpePage(matchString, start, CPE_PAGE_SIZE);
			Files.createDirectories(file.getParent());
			Files.writeString(file, body, StandardCharsets.UTF_8);
			return jsonMapper.readTree(body);
		} catch (IOException e) {
			throw new UncheckedIOException("Could not read or save " + file, e);
		}
	}

	private List<SoftwareProduct> software(Path file) {
		Path saved = downloader.download(properties.assetBase().endoflifeUrl(), file);
		try {
			return EndOfLifeCatalog.parse(jsonMapper.readTree(Files.readString(saved, StandardCharsets.UTF_8)));
		} catch (IOException e) {
			throw new UncheckedIOException("Could not read " + saved, e);
		}
	}

	private void writeSoftware(Path file, List<SoftwareProduct> products, LocalDate date) {
		List<String> lines = new ArrayList<>();
		lines.add(csv("product", "label", "category", "cpe", "release", "release_date", "eol_from", "is_eol",
				"latest", "latest_date", "source", "retrieved"));
		for (SoftwareProduct product : products) {
			for (SoftwareRelease release : product.releases()) {
				lines.add(csv(product.name(), product.label(), product.category(), product.cpe(), release.name(),
						text(release.releaseDate()), text(release.eolFrom()), text(release.eol()), release.latest(),
						text(release.latestDate()), "endoflife.date", date.toString()));
			}
		}
		write(file, lines);
	}

	private static List<String> reportLines(Map<String, int[]> report) {
		List<String> lines = new ArrayList<>();
		lines.add(csv("type", "vendor", "models", "with_hardware_cpe", "with_firmware_cpe", "found_by_family"));
		report.forEach((typeAndVendor, counts) -> {
			String[] key = typeAndVendor.split("\t");
			lines.add(csv(key[0], key[1], String.valueOf(counts[0]), String.valueOf(counts[1]),
					String.valueOf(counts[2]), String.valueOf(counts[3])));
		});
		return lines;
	}

	private static String text(Object value) {
		return value == null ? null : value.toString();
	}

	/** One CSV line, every field quoted; null becomes an empty field. */
	static String csv(String... fields) {
		StringBuilder line = new StringBuilder();
		for (int i = 0; i < fields.length; i++) {
			if (i > 0) {
				line.append(',');
			}
			line.append('"').append(fields[i] == null ? "" : fields[i].replace("\"", "\"\"")).append('"');
		}
		return line.toString();
	}

	private static void write(Path file, List<String> lines) {
		try {
			Files.createDirectories(file.getParent());
			Files.write(file, lines, StandardCharsets.UTF_8);
		} catch (IOException e) {
			throw new UncheckedIOException("Could not write " + file, e);
		}
	}

}
