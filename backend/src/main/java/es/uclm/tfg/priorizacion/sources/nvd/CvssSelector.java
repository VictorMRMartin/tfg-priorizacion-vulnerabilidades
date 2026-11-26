package es.uclm.tfg.priorizacion.sources.nvd;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.function.Predicate;

import org.springframework.stereotype.Component;

import tools.jackson.databind.JsonNode;

/** Picks one CVSS score from the several a CVE can carry. */
@Component
public class CvssSelector {

	/** Source of NVD's own scores. */
	static final String NVD = "nvd@nist.gov";

	/** CISA-ADP signs its scores with this organization UUID (seen in real NVD responses, Nov 2026). */
	static final String CISA_ADP = "134c704f-9b21-4f2e-91b3-4a467353bcc0";

	/**
	 * From cve.metrics.cvssMetricV31[], in this order:
	 * <ol>
	 * <li>NVD: type "Primary" with source nvd@nist.gov;</li>
	 * <li>the CNA: a "Secondary" score that isn't CISA-ADP's (a CNA may also sign with a UUID);</li>
	 * <li>CISA-ADP: the "Secondary" score signed with its UUID.</li>
	 * </ol>
	 * Empty if the CVE has no CVSS 3.1 at all. The source of the result is "NVD", "CNA" or "CISA-ADP".
	 */
	public Optional<CvssScore> select(JsonNode cve) {
		List<JsonNode> metrics = new ArrayList<>();
		for (JsonNode metric : cve.path("metrics").path("cvssMetricV31")) {
			metrics.add(metric);
		}

		return first(metrics, m -> isType(m, "Primary") && source(m).equals(NVD)).map(m -> toScore(m, "NVD"))
				.or(() -> first(metrics, m -> isType(m, "Secondary") && !source(m).equals(CISA_ADP))
						.map(m -> toScore(m, "CNA")))
				.or(() -> first(metrics, m -> source(m).equals(CISA_ADP))
						.map(m -> toScore(m, "CISA-ADP")));
	}

	private static Optional<JsonNode> first(List<JsonNode> metrics, Predicate<JsonNode> condition) {
		return metrics.stream().filter(condition).findFirst();
	}

	private static boolean isType(JsonNode metric, String type) {
		return metric.path("type").asString().equals(type);
	}

	private static String source(JsonNode metric) {
		return metric.path("source").asString();
	}

	private static CvssScore toScore(JsonNode metric, String source) {
		JsonNode data = metric.path("cvssData");
		return new CvssScore(
				data.path("baseScore").decimalValue(),
				data.path("version").asString(),
				data.path("vectorString").asString(),
				source);
	}

}
