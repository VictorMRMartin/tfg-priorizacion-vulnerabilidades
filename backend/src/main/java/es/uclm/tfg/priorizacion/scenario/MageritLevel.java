package es.uclm.tfg.priorizacion.scenario;

/** MAGERIT 5-level valuation of a security dimension: MB, B, M, A, MA. */
public enum MageritLevel {
	VERY_LOW("MB"),
	LOW("B"),
	MEDIUM("M"),
	HIGH("A"),
	VERY_HIGH("MA");

	/** The letters MAGERIT uses (and the sector templates): MB, B, M, A, MA. */
	private final String code;

	MageritLevel(String code) {
		this.code = code;
	}

	public String code() {
		return code;
	}

	/** "MA" -> VERY_HIGH, and so on; upper or lower case. */
	public static MageritLevel fromCode(String code) {
		for (MageritLevel level : values()) {
			if (level.code.equalsIgnoreCase(code.trim())) {
				return level;
			}
		}
		throw new IllegalArgumentException("Unknown MAGERIT level '" + code + "' (use MB, B, M, A or MA)");
	}
}
