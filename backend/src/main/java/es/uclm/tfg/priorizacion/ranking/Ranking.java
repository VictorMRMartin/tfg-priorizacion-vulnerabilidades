package es.uclm.tfg.priorizacion.ranking;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.OptionalDouble;

/** Orders the CVEs of a scenario with one strategy (S1-9). */
public final class Ranking {

	private Ranking() {
	}

	/**
	 * The CVEs from the highest score to the lowest, then the ones the strategy cannot score (decision 4). Ties are
	 * broken as RF-16 says: more services reached, then older, then by id.
	 */
	public static List<RankedCve> of(PrioritizationStrategy strategy, List<Candidate> candidates) {
		List<Scored> sorted = candidates.stream()
				.map(c -> new Scored(c, strategy.score(c)))
				.sorted(Comparator.comparing((Scored s) -> s.score().isEmpty())
						.thenComparing(Comparator.comparingDouble((Scored s) -> s.score().orElse(0)).reversed())
						.thenComparing(Comparator.comparingInt((Scored s) -> s.candidate().services().size()).reversed())
						.thenComparing(s -> s.candidate().cve().getPublished())
						.thenComparing(s -> s.candidate().cve().getId()))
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
