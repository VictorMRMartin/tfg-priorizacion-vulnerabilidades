package es.uclm.tfg.priorizacion.control;

import java.util.EnumSet;
import java.util.Set;

import es.uclm.tfg.priorizacion.vulnerability.Cve;
import es.uclm.tfg.priorizacion.vulnerability.CvssImpact;

/**
 * The MAGERIT threats the MVP works with (S1-7). MARISMA values threats, not CVEs, so every CVE falls into one or
 * more of them: in the MVP from its CVSS impact (S1-8), from sprint 2 through CWE -> CAPEC, as MARISMA-BP does.
 * The names are the same in MAGERIT v3 and v4; the codes are the ones of v3, because v4 has none, so the pages only
 * show the names (S3-1).
 */
public enum Threat {

	UNAUTHORISED_ACCESS("A.11", "Acceso no autorizado"),
	DELIBERATE_MODIFICATION("A.15", "Modificación deliberada de la información"),
	DISCLOSURE("A.19", "Divulgación de información"),
	DENIAL_OF_SERVICE("A.24", "Denegación de servicio");

	private final String code;
	private final String label;

	Threat(String code, String label) {
		this.code = code;
		this.label = label;
	}

	/**
	 * The threats a CVE brings, from its CVSS impacts (S1-8, decision 2): confidentiality is [A.19], integrity
	 * [A.15] and availability [A.24], high or low; [A.11] is a CVE that needs no account (privileges N) and reaches
	 * confidentiality or integrity. A CVE without impacts brings none.
	 */
	public static Set<Threat> of(Cve cve) {
		Set<Threat> threats = EnumSet.noneOf(Threat.class);
		boolean confidentiality = damages(cve.getConfidentialityImpact());
		boolean integrity = damages(cve.getIntegrityImpact());
		if (confidentiality) {
			threats.add(DISCLOSURE);
		}
		if (integrity) {
			threats.add(DELIBERATE_MODIFICATION);
		}
		if (damages(cve.getAvailabilityImpact())) {
			threats.add(DENIAL_OF_SERVICE);
		}
		if (cve.getPrivilegesRequired() == CvssImpact.NONE && (confidentiality || integrity)) {
			threats.add(UNAUTHORISED_ACCESS);
		}
		return threats;
	}

	private static boolean damages(CvssImpact impact) {
		return impact == CvssImpact.LOW || impact == CvssImpact.HIGH;
	}

	/** MAGERIT v3 code, e.g. A.11. */
	public String getCode() {
		return code;
	}

	public String getLabel() {
		return label;
	}

}
