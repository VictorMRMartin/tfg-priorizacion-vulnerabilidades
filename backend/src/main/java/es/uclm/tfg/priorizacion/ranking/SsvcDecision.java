package es.uclm.tfg.priorizacion.ranking;

/** S4 (SSVC): CISA's four actions, from the least to the most urgent. */
public enum SsvcDecision {
	TRACK("Track"), TRACK_STAR("Track*"), ATTEND("Attend"), ACT("Act");

	private final String label;

	SsvcDecision(String label) {
		this.label = label;
	}

	/** As CISA writes it. */
	public String label() {
		return label;
	}
}
