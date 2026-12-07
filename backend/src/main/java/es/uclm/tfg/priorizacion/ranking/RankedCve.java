package es.uclm.tfg.priorizacion.ranking;

/**
 * One row of the order: a CVE, its position and its score with the strategy used.
 *
 * @param position from 1
 * @param cveId the CVE
 * @param score what the strategy gave it
 */
public record RankedCve(int position, String cveId, Double score) {
}
