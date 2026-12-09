package es.uclm.tfg.priorizacion.assetbase;

import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;

import tools.jackson.databind.JsonNode;

/**
 * Reads https://endoflife.date/api/v1/products/full: {"result": [{"name", "label", "category",
 * "identifiers": [{"type": "cpe", "id": "cpe:2.3:a:postgresql:postgresql"}, ...], "releases": [{"name",
 * "releaseDate", "isEol", "eolFrom", "latest": {"name", "date"}}, ...]}, ...]}.
 */
public final class EndOfLifeCatalog {

	private EndOfLifeCatalog() {
	}

	public static List<SoftwareProduct> parse(JsonNode root) {
		List<SoftwareProduct> products = new ArrayList<>();
		for (JsonNode product : root.path("result")) {
			List<SoftwareRelease> releases = new ArrayList<>();
			for (JsonNode release : product.path("releases")) {
				JsonNode latest = release.path("latest");
				releases.add(new SoftwareRelease(text(release.path("name")), date(release.path("releaseDate")),
						date(release.path("eolFrom")), bool(release.path("isEol")), text(latest.path("name")),
						date(latest.path("date"))));
			}
			products.add(new SoftwareProduct(text(product.path("name")), text(product.path("label")),
					text(product.path("category")), cpe23(product.path("identifiers")), releases));
		}
		return products;
	}

	/**
	 * endoflife.date gives the CPE in both forms (cpe:2.3:... and the older cpe:/...); NVD uses the 2.3 one. A
	 * product with only the old form (Oracle Solaris) gets it rewritten: cpe:/o:oracle:solaris is
	 * cpe:2.3:o:oracle:solaris.
	 */
	private static String cpe23(JsonNode identifiers) {
		String old = null;
		for (JsonNode identifier : identifiers) {
			String id = text(identifier.path("id"));
			if (!"cpe".equals(text(identifier.path("type"))) || id == null) {
				continue;
			}
			if (id.startsWith("cpe:2.3:")) {
				return id;
			}
			if (id.startsWith("cpe:/") && old == null) {
				old = "cpe:2.3:" + id.substring("cpe:/".length());
			}
		}
		return old;
	}

	private static String text(JsonNode node) {
		return node == null || node.isMissingNode() || node.isNull() ? null : node.asString();
	}

	private static Boolean bool(JsonNode node) {
		return node != null && node.isBoolean() ? node.booleanValue() : null;
	}

	private static LocalDate date(JsonNode node) {
		String text = text(node);
		return text == null || !node.isString() ? null : LocalDate.parse(text);
	}

}
