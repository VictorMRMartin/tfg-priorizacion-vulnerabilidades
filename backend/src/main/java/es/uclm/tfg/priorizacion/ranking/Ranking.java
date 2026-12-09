package es.uclm.tfg.priorizacion.ranking;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.OptionalDouble;

/** Orders the CVEs of a scenario with one strategy (S1-9). */
public final class Ranking {

	/** RF-16, the same for every strategy: more services reached first, then the older CVE, then by id. */
	static final Comparator<Candidate> TIE_BREAKERS = Comparator
			.comparingInt((Candidate c) -> c.services().size()).reversed()
			.thenComparing(c -> c.cve().getPublished())
			.thenComparing(c -> c.cve().getId());

	private Ranking() {
	}

	/**
	 * The CVEs from the highest score to the lowest, then the ones the strategy cannot score (decision 4), each
	 * group with the tie-breakers of RF-16.
	 */
	public static List<RankedCve> of(PrioritizationStrategy strategy, List<Candidate> candidates) {
		List<Scored> sorted = candidates.stream()
				.map(c -> new Scored(c, strategy.score(c)))
				.sorted(Comparator.comparing((Scored s) -> s.score().isEmpty())
						.thenComparing(Comparator.comparingDouble((Scored s) -> s.score().orElse(0)).reversed())
						.thenComparing(Scored::candidate, TIE_BREAKERS))
				.toList();
		List<RankedCve> ranking = new ArrayList<>();
		for (Scored scored : sorted) {
			Double score = scored.score().isPresent() ? scored.score().getAsDouble() : null;
			ranking.add(new RankedCve(ranking.size() + 1, scored.candidate().cve().getId(), score));
		}
		return ranking;
	}

	private record Scored(Candidate candidate, OptionalDouble score) {
	}

}
