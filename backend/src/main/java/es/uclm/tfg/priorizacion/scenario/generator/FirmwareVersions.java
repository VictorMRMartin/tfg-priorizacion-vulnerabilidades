package es.uclm.tfg.priorizacion.scenario.generator;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The firmware versions in the NVD CPE dictionary pages that S1-16 saved in data/raw/nvd-cpe/&lt;date&gt;/
 * (&lt;vendor&gt;_o_&lt;start&gt;.json), so generating a catalogue asks NVD nothing for the firmware. A vendor's pages are
 * read the first time one of its models is drawn.
 */
public class FirmwareVersions {

	private final Path folder;

	private final JsonMapper jsonMapper;

	private final Map<String, Map<String, List<CpeEntry>>> byVendor = new HashMap<>();

	public FirmwareVersions(Path folder, JsonMapper jsonMapper) {
		this.folder = folder;
		this.jsonMapper = jsonMapper;
	}

	/** The dictionary names of this firmware, e.g. of cpe:2.3:o:dell:poweredge_r240_firmware; empty if none. */
	public List<CpeEntry> of(String firmwareCpe) {
		String[] fields = firmwareCpe.split(":");
		return byVendor.computeIfAbsent(fields[3], this::load).getOrDefault(fields[4], List.of());
	}

	private Map<String, List<CpeEntry>> load(String vendor) {
		Map<String, List<CpeEntry>> byProduct = new HashMap<>();
		try (Stream<Path> files = Files.list(folder)) {
			for (Path page : files.filter(f -> f.getFileName().toString().matches(vendor + "_o_\\d+\\.json")).toList()) {
				for (CpeEntry entry : parse(jsonMapper.readTree(page.toFile()))) {
					byProduct.computeIfAbsent(entry.cpeName().split("(?<!\\\\):")[4], p -> new ArrayList<>()).add(entry);
				}
			}
		} catch (IOException e) {
			throw new UncheckedIOException("Could not read the NVD CPE pages in " + folder, e);
		}
		return byProduct;
	}

	/** The names of one page of the NVD CPE API: {"products": [{"cpe": {"cpeName", "created", "deprecated"}}]}. */
	static List<CpeEntry> parse(JsonNode page) {
		List<CpeEntry> entries = new ArrayList<>();
		for (JsonNode product : page.path("products")) {
			JsonNode cpe = product.path("cpe");
			entries.add(CpeEntry.of(cpe.path("cpeName").asString(),
					LocalDateTime.parse(cpe.path("created").asString()).toLocalDate(),
					cpe.path("deprecated").asBoolean(false)));
		}
		return entries;
	}

}
