package es.uclm.tfg.priorizacion.assetbase;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Reads back the files {@link AssetBaseBuilder} writes in data/asset-base/&lt;date&gt;/, for the catalogue generator
 * (S1-17).
 */
public final class AssetBaseFiles {

	private AssetBaseFiles() {
	}

	/**
	 * A model of equipment.csv.
	 * @param hardwareCpe CPE prefix of the device, e.g. cpe:2.3:h:dell:poweredge_r240; empty if NVD has none
	 * @param firmwareCpe CPE prefix of its firmware, e.g. cpe:2.3:o:dell:poweredge_r240_firmware; empty if none
	 * @param source      where the model comes from, e.g. linuxhw/DMI Server/Dell/PowerEdge/PowerEdge R240
	 */
	public record Equipment(String type, String vendor, String model, String hardwareCpe, String firmwareCpe,
			String source) {

		/** Whether NVD knows both the device and its firmware, so it can be a device with its layers. */
		public boolean hasFirmware() {
			return !hardwareCpe.isEmpty() && !firmwareCpe.isEmpty();
		}
	}

	/** Every row of equipment.csv, in the file's order. */
	public static List<Equipment> readEquipment(Path file) {
		List<Equipment> equipment = new ArrayList<>();
		for (Map<String, String> row : rows(file)) {
			equipment.add(new Equipment(row.get("type"), row.get("vendor"), row.get("model"), row.get("hardware_cpe"),
					row.get("firmware_cpe"), row.get("source")));
		}
		return equipment;
	}

	/** The products of software.csv by their endoflife.date name (ubuntu, firefox...), each with its releases. */
	public static Map<String, SoftwareProduct> readSoftware(Path file) {
		Map<String, List<Map<String, String>>> byProduct = new LinkedHashMap<>();
		for (Map<String, String> row : rows(file)) {
			byProduct.computeIfAbsent(row.get("product"), product -> new ArrayList<>()).add(row);
		}
		Map<String, SoftwareProduct> products = new LinkedHashMap<>();
		byProduct.forEach((name, own) -> {
			Map<String, String> first = own.getFirst();
			List<SoftwareRelease> releases = own.stream()
					.map(row -> new SoftwareRelease(row.get("release"), date(row.get("release_date")),
							date(row.get("eol_from")), bool(row.get("is_eol")), empty(row.get("latest")),
							date(row.get("latest_date"))))
					.toList();
			products.put(name, new SoftwareProduct(name, first.get("label"), first.get("category"),
					empty(first.get("cpe")), releases));
		});
		return products;
	}

	/** The rows of a CSV file with a header line, each as column name to value. */
	private static List<Map<String, String>> rows(Path file) {
		List<String> lines;
		try {
			lines = Files.readAllLines(file, StandardCharsets.UTF_8);
		} catch (IOException e) {
			throw new UncheckedIOException("Could not read " + file, e);
		}
		List<String> header = fields(lines.getFirst());
		List<Map<String, String>> rows = new ArrayList<>();
		for (String line : lines.subList(1, lines.size())) {
			if (line.isBlank()) {
				continue;
			}
			List<String> values = fields(line);
			Map<String, String> row = new LinkedHashMap<>();
			for (int i = 0; i < header.size(); i++) {
				row.put(header.get(i), i < values.size() ? values.get(i) : "");
			}
			rows.add(row);
		}
		return rows;
	}

	/** The fields of one CSV line as {@link AssetBaseBuilder#csv} writes it: quoted, with "" for a quote. */
	static List<String> fields(String line) {
		List<String> fields = new ArrayList<>();
		StringBuilder field = new StringBuilder();
		boolean quoted = false;
		for (int i = 0; i < line.length(); i++) {
			char c = line.charAt(i);
			if (quoted) {
				if (c == '"' && i + 1 < line.length() && line.charAt(i + 1) == '"') {
					field.append('"');
					i++;
				} else if (c == '"') {
					quoted = false;
				} else {
					field.append(c);
				}
			} else if (c == '"') {
				quoted = true;
			} else if (c == ',') {
				fields.add(field.toString());
				field.setLength(0);
			} else {
				field.append(c);
			}
		}
		fields.add(field.toString());
		return fields;
	}

	private static String empty(String value) {
		return value == null || value.isEmpty() ? null : value;
	}

	private static LocalDate date(String value) {
		return value == null || value.isEmpty() ? null : LocalDate.parse(value);
	}

	private static Boolean bool(String value) {
		return value == null || value.isEmpty() ? null : Boolean.valueOf(value);
	}

}
