package es.uclm.tfg.priorizacion.sources.nvd;

import java.math.BigDecimal;

import es.uclm.tfg.priorizacion.vulnerability.AttackVector;
import es.uclm.tfg.priorizacion.vulnerability.CvssImpact;

/**
 * The CVSS score chosen for a CVE, who gave it, and the parts of it the strategies use: the impact on
 * confidentiality, integrity and availability, the attack vector and the privileges required.
 */
public record CvssScore(BigDecimal baseScore, String version, String vector, String source,
		CvssImpact confidentiality, CvssImpact integrity, CvssImpact availability, AttackVector attackVector,
		CvssImpact privilegesRequired) {
}
