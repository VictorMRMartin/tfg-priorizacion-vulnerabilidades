package es.uclm.tfg.priorizacion.ranking;

import java.util.OptionalDouble;

/**
 * The common interface of the prioritization strategies (RNF-07): each one gives a score to a CVE, and Ranking
 * orders by it with the same tie-breakers for all (RF-16).
 */
public interface PrioritizationStrategy {

	/** S1 to S6. */
	String id();

	/** What it orders by, as it is written next to the id: "gravedad, CVSS". */
	String name();

	/** The higher, the sooner it should be treated; empty if the CVE lacks the data this strategy needs. */
	OptionalDouble score(Candidate candidate);

	/** What the panel shows next to the score when the strategy decides by category ("Act", "14 días"); null if not. */
	default String label(Candidate candidate) {
		return null;
	}

	/** True if some data the strategy needs was missing and it was approximated from other data; the panel marks it. */
	default boolean approximated(Candidate candidate) {
		return false;
	}

}
