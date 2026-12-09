package es.uclm.tfg.priorizacion.sources.nvd;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.function.Predicate;

import org.springframework.stereotype.Component;

import es.uclm.tfg.priorizacion.vulnerability.AttackVector;
import es.uclm.tfg.priorizacion.vulnerability.CvssImpact;
import tools.jackson.databind.JsonNode;

/** Picks one CVSS score from the several a CVE can carry. */
@Component
public class CvssSelector {

	/** Source of NVD's own scores. */
	static final String NVD = "nvd@nist.gov";

	/** CISA-ADP signs its scores with this organization UUID (seen in real NVD responses, Nov 2026). */
	static final String CISA_ADP = "134c704f-9b21-4f2e-91b3-4a467353bcc0";

	/**
	 * CVSS versions in the order they are tried: 3.1 first; 4.0 if there is no 3.1 (some CNAs score only
	 * with 4.0); 3.0 last (NVD analysed with it from 2016 to 2019, and those CVEs have no 3.1).
	 */
	private static final List<String> VERSIONS = List.of("cvssMetricV31", "cvssMetricV40", "cvssMetricV30");

	/**
	 * From the first version in VERSIONS that the CVE has, in this order:
	 * <ol>
	 * <li>NVD: type "Primary" with source nvd@nist.gov;</li>
	 * <li>the CNA: a "Secondary" score that isn't CISA-ADP's (a CNA may also sign with a UUID);</li>
	 * <li>CISA-ADP: the "Secondary" score signed with its UUID.</li>
	 * </ol>
	 * Empty if the CVE has no CVSS 3.x or 4.0 at all. The source of the result is "NVD", "CNA" or "CISA-ADP".
	 */
	public Optional<CvssScore> select(JsonNode cve) {
		for (String version : VERSIONS) {
			Optional<CvssScore> score = selectFrom(cve.path("metrics").path(version));
			if (score.isPresent()) {
				return score;
			}
		}
		return Optional.empty();
	}

	private static Optional<CvssScore> selectFrom(JsonNode metricList) {
		List<JsonNode> metrics = new ArrayList<>();
		for (JsonNode metric : metricList) {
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

	/**
	 * CVSS 3.x names the impacts confidentialityImpact, integrityImpact and availabilityImpact; CVSS 4.0
	 * names the impacts on the vulnerable system vulnConfidentialityImpact... (its "subsequent system"
	 * impacts are left out, as 3.x has none).
	 */
	private static CvssScore toScore(JsonNode metric, String source) {
		JsonNode data = metric.path("cvssData");
		boolean v4 = data.has("vulnConfidentialityImpact");
		return new CvssScore(
				data.path("baseScore").decimalValue(),
				data.path("version").asString(),
				data.path("vectorString").asString(),
				source,
				impact(data, v4 ? "vulnConfidentialityImpact" : "confidentialityImpact"),
				impact(data, v4 ? "vulnIntegrityImpact" : "integrityImpact"),
				impact(data, v4 ? "vulnAvailabilityImpact" : "availabilityImpact"),
				AttackVector.fromNvd(data.path("attackVector").asString(null)),
				impact(data, "privilegesRequired"));
	}

	private static CvssImpact impact(JsonNode data, String field) {
		return CvssImpact.fromNvd(data.path(field).asString(null));
	}

}
