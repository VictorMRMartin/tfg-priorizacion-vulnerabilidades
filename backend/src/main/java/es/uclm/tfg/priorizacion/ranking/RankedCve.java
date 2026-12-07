package es.uclm.tfg.priorizacion.ranking;

/**
 * One row of the order: a CVE, its position and its score with the strategy used.
 *
 * @param position from 1
 * @param cveId the CVE
 * @param score what the strategy gave it; null if the CVE lacks the data the strategy needs
 */
public record RankedCve(int position, String cveId, Double score) {

	/** Shown as "sin datos": it goes at the end of the order (decision 4). */
	public boolean noData() {
		return score == null;
	}

}
