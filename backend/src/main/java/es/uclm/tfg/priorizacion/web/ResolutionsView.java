package es.uclm.tfg.priorizacion.web;

import java.time.Instant;
import java.util.List;

/**
 * What is resolved in a catalogue and how it got there (S3-2, RF-38).
 *
 * @param total    how many CVEs the catalogue has, published before T: resolved and pending
 * @param resolved the ids of those resolved now
 * @param changes  the history, the latest change first
 */
public record ResolutionsView(String scenario, int total, List<String> resolved, List<Change> changes) {

	/**
	 * @param resolved      true = marked as resolved; false = opened again
	 * @param resolvedAfter how many CVEs of the catalogue were resolved after this change
	 */
	public record Change(String cve, boolean resolved, Instant at, int resolvedAfter) {
	}

}
