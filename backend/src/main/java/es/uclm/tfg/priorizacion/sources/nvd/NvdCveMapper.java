package es.uclm.tfg.priorizacion.sources.nvd;

import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.ZoneOffset;

import org.springframework.stereotype.Component;

import es.uclm.tfg.priorizacion.vulnerability.Cve;
import es.uclm.tfg.priorizacion.vulnerability.SsvcExploitation;
import es.uclm.tfg.priorizacion.vulnerability.SsvcTechnicalImpact;
import tools.jackson.databind.JsonNode;

/**
 * Turns a "cve" node of the NVD API into our Cve entity: the CVSS score CvssSelector picks with its impacts,
 * CISA's SSVC points and the day the CVE entered KEV.
 */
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
		cvssSelector.select(node).ifPresent(score -> {
			cve.setCvss(score.baseScore(), score.version(), score.vector(), score.source());
			cve.setCvssMetrics(score.confidentiality(), score.integrity(), score.availability(),
					score.attackVector(), score.privilegesRequired());
		});
		setSsvc(cve, node);
		String kevDate = node.path("cisaExploitAdd").asString(null);
		cve.setCisaExploitAdd(kevDate == null ? null : LocalDate.parse(kevDate));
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

	/**
	 * "metrics": {"ssvcV203": [{"source": CISA-ADP, "ssvcData": {"options": [{"exploitation": "active"},
	 * {"automatable": "yes"}, {"technicalImpact": "total"}], ...}}]}. Only CISA-ADP gives SSVC points; if
	 * there were several entries, CISA's wins.
	 */
	private static void setSsvc(Cve cve, JsonNode node) {
		JsonNode chosen = null;
		for (JsonNode entry : node.path("metrics").path("ssvcV203")) {
			if (chosen == null || CvssSelector.CISA_ADP.equals(entry.path("source").asString())) {
				chosen = entry;
			}
		}
		if (chosen == null) {
			return;
		}
		String exploitation = null;
		String automatable = null;
		String technicalImpact = null;
		for (JsonNode option : chosen.path("ssvcData").path("options")) {
			exploitation = option.path("exploitation").asString(exploitation);
			automatable = option.path("automatable").asString(automatable);
			technicalImpact = option.path("technicalImpact").asString(technicalImpact);
		}
		cve.setSsvc(SsvcExploitation.fromNvd(exploitation),
				automatable == null ? null : "yes".equalsIgnoreCase(automatable),
				SsvcTechnicalImpact.fromNvd(technicalImpact));
	}

}
