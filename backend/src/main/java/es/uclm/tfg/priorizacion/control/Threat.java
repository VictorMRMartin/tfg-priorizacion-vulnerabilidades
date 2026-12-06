package es.uclm.tfg.priorizacion.control;

/**
 * The MAGERIT threats the MVP works with (S1-7). MARISMA values threats, not CVEs, so every CVE falls into one or
 * more of them: in the MVP from its CVSS impact (S1-8), from sprint 2 through CWE -> CAPEC, as MARISMA-BP does.
 * The names are the ones of the MAGERIT v3 catalogue.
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

	/** MAGERIT code, e.g. A.11. */
	public String getCode() {
		return code;
	}

	public String getLabel() {
		return label;
	}

}
