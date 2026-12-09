package es.uclm.tfg.priorizacion.assetbase;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * The product names of the NVD CPE dictionary, by part and vendor. The part is "h" for hardware, "o" for an operating
 * system or firmware and "a" for an application: a laptop is in NVD twice, as "h" and as its firmware "o".
 */
public class CpeDictionary {

	private final Map<String, Set<String>> products = new HashMap<>();

	/** Every ending of every name that starts at a '_' ("_nuc10i3fnh_firmware"), to its name. */
	private final Map<String, Map<String, String>> endings = new HashMap<>();

	/** Adds the product of a CPE name such as cpe:2.3:o:lenovo:thinkpad_t470_firmware:-:*:*:*:*:*:*:*. */
	public void add(String cpeName) {
		String[] fields = cpeName.split("(?<!\\\\):");
		if (fields.length <= 4) {
			return;
		}
		String partAndVendor = fields[2] + ":" + fields[3];
		String product = fields[4];
		products.computeIfAbsent(partAndVendor, k -> new HashSet<>()).add(product);
		Map<String, String> byEnding = endings.computeIfAbsent(partAndVendor, k -> new HashMap<>());
		for (int i = product.indexOf('_'); i >= 0; i = product.indexOf('_', i + 1)) {
			byEnding.merge(product.substring(i), product, (one, other) -> one.compareTo(other) <= 0 ? one : other);
		}
	}

	public boolean contains(String part, String vendor, String product) {
		return products.getOrDefault(part + ":" + vendor, Set.of()).contains(product);
	}

	/**
	 * The product whose name ends with this text, which starts with '_' ("_nuc10i3fnh_firmware" ends
	 * "nuc_10_performance_kit_nuc10i3fnh_firmware"); the first in alphabetical order if several do, or null.
	 */
	public String endingWith(String part, String vendor, String ending) {
		return endings.getOrDefault(part + ":" + vendor, Map.of()).get(ending);
	}

	/** How many distinct products this vendor has in this part. */
	public int count(String part, String vendor) {
		return products.getOrDefault(part + ":" + vendor, Set.of()).size();
	}

}
