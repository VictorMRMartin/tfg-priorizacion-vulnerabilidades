package es.uclm.tfg.priorizacion.sources.nvd;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;

import org.springframework.stereotype.Component;

import es.uclm.tfg.priorizacion.vulnerability.Cve;
import tools.jackson.databind.JsonNode;

/** Turns a "cve" node of the NVD API into our Cve entity, with the CVSS score CvssSelector picks. */
@Component
public class NvdCveMapper {

	private final CvssSelector cvssSelector;

	public NvdCveMapper(CvssSelector cvssSelector) {
		this.cvssSelector = cvssSelector;
	}

	public Cve toCve(JsonNode node) {
		Cve cve = new Cve(node.path("id").asString(), instant(node, "published"));
		cve.setLastModified(instant(node, "lastModified"));
		cve.setVulnStatus(node.path("vulnStatus").asString(null));
		cve.setDescription(englishDescription(node));
		cvssSelector.select(node).ifPresent(score -> cve.setCvss(score.baseScore(), score.version(),
				score.vector(), score.source()));
		return cve;
	}

	/** NVD writes dates as "2024-07-01T19:15:04.977": UTC, without the zone. */
	static Instant instant(JsonNode node, String field) {
		String text = node.path(field).asString(null);
		return text == null ? null : LocalDateTime.parse(text).toInstant(ZoneOffset.UTC);
	}

	/** "descriptions": [{"lang": "en", "value": "..."}, {"lang": "es", ...}] */
	private static String englishDescription(JsonNode node) {
		for (JsonNode description : node.path("descriptions")) {
			if ("en".equals(description.path("lang").asString())) {
				return description.path("value").asString();
			}
		}
		return null;
	}

}
