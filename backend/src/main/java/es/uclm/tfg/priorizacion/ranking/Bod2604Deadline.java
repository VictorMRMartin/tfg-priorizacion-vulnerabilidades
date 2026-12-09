package es.uclm.tfg.priorizacion.ranking;

/** S5 (BOD 26-04): the deadlines of table 1, from the least to the most urgent. */
public enum Bod2604Deadline {
	NEXT_UPGRADE("En la próxima actualización"),
	SIXTY_DAYS("60 días"),
	FOURTEEN_DAYS("14 días"),
	THREE_DAYS("3 días"),
	THREE_DAYS_AND_FORENSIC_TRIAGE("3 días y triaje forense");

	private final String label;

	Bod2604Deadline(String label) {
		this.label = label;
	}

	/** As the panel shows it. */
	public String label() {
		return label;
	}
}
