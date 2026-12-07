package es.uclm.tfg.priorizacion.ranking;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/** Orders the CVEs of a scenario with one strategy (S1-9). */
public final class Ranking {

	private Ranking() {
	}

	public static List<RankedCve> of(PrioritizationStrategy strategy, List<Candidate> candidates) {
		List<Candidate> sorted = candidates.stream()
				.sorted(Comparator.comparingDouble((Candidate c) -> strategy.score(c).getAsDouble()).reversed()
						.thenComparing(Comparator.comparingInt((Candidate c) -> c.services().size()).reversed())
						.thenComparing(c -> c.cve().getPublished())
						.thenComparing(c -> c.cve().getId()))
				.toList();
		List<RankedCve> ranking = new ArrayList<>();
		for (Candidate candidate : sorted) {
			ranking.add(new RankedCve(ranking.size() + 1, candidate.cve().getId(),
					strategy.score(candidate).getAsDouble()));
		}
		return ranking;
	}

}
