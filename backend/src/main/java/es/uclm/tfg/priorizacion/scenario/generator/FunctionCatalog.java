package es.uclm.tfg.priorizacion.scenario.generator;

import java.util.List;
import java.util.Optional;

/**
 * scenarios/catalogo-funciones.json, written by hand: for each business function, its MAGERIT asset type (S2-5) and
 * the candidate products, fixed before looking at any CVE, EPSS or KEV data.
 */
public record FunctionCatalog(String description, List<Function> functions) {

	public Function function(String id) {
		return functions.stream()
				.filter(f -> f.id().equals(id))
				.findFirst()
				.orElseThrow(() -> new IllegalArgumentException("Function '" + id + "' is not in the catalogue"));
	}

	/**
	 * A business function.
	 * @param mageritType the MAGERIT v3 asset type it corresponds to (S2-5)
	 * @param assetType   servidor, aplicacion or equipo-red, as the catalogues of sprint 0 call it
	 */
	public record Function(String id, String name, MageritAssetType mageritType, String assetType,
			List<Candidate> candidates) {

		/** The candidate with this key (vendor_product), if the function has it. */
		public Optional<Candidate> candidate(String key) {
			return candidates.stream().filter(c -> c.key().equals(key)).findFirst();
		}
	}

	/**
	 * A candidate product.
	 * @param name       how the product is written, e.g. Apache HTTP Server, for the page «Perfiles» (S3-1)
	 * @param cpe        CPE prefix without version, e.g. cpe:2.3:a:apache:http_server
	 * @param repo       the project's Git repository, where the release tags and their dates come from; null when it
	 *                   has no official one, and its versions come from the NVD CPE dictionary (S2-5)
	 * @param tagPattern regular expression of a release tag: group "v" is the version ('_' becomes '.'),
	 *                   optional group "u" the update (OpenSSH's P1 becomes p1)
	 * @param webApplication whether it is a web application, for the catalogues of S1-17 (optional, false if missing)
	 */
	public record Candidate(String name, String cpe, String repo, String tagPattern, Boolean webApplication) {

		public boolean isWebApplication() {
			return Boolean.TRUE.equals(webApplication);
		}

		/** False when its versions come from the NVD CPE dictionary. */
		public boolean hasRepo() {
			return repo != null;
		}

		/** vendor_product: names the version file and the Git cache, and the product a profile chooses (S3-1). */
		public String key() {
			String[] parts = cpe.split(":");
			return parts[3] + "_" + parts[4];
		}
	}

}
