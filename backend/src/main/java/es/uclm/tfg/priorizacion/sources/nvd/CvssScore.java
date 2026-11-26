package es.uclm.tfg.priorizacion.sources.nvd;

import java.math.BigDecimal;

/** The CVSS score chosen for a CVE and who gave it. */
public record CvssScore(BigDecimal baseScore, String version, String vector, String source) {
}
