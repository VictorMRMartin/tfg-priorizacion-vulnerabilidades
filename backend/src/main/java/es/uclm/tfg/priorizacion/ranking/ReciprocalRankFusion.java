package es.uclm.tfg.priorizacion.ranking;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Combines the orders of several strategies into one (S2-2, RF-36) by reciprocal rank fusion (Cormack, Clarke and
 * Büttcher, 2009): each CVE adds 1 / (60 + its position) for every order that scores it, all orders with the same
 * weight. It needs only the positions, so it mixes scores of different scales (a CVSS, a risk from 1 to 500, an
 * EPSS) without normalising them. An order that cannot score a CVE (decision 4) adds nothing for it. Ties follow the
 * tie-breakers of RF-16, as in every order.
 */
public final class ReciprocalRankFusion {

	/** The constant of the original paper: it keeps a first place from weighing much more than a second one. */
	public static final int K = 60;

	private ReciprocalRankFusion() {
	}

	/**
	 * @param orders     the order of each strategy, all of the same candidates
	 * @param candidates the CVEs ordered, for the tie-breakers
	 * @param top        how many first places make a "top" (10 on the dashboard)
	 * @return every candidate, from the highest fused score to the lowest
	 */
	public static List<FusedCve> of(List<List<RankedCve>> orders, List<Candidate> candidates, int top) {
		Map<String, List<Integer>> positions = new HashMap<>();
		for (List<RankedCve> order : orders) {
			for (RankedCve ranked : order) {
				if (!ranked.noData()) {
					positions.computeIfAbsent(ranked.cveId(), id -> new ArrayList<>()).add(ranked.position());
				}
			}
		}
		Map<String, Double> scores = new HashMap<>();
		for (Candidate candidate : candidates) {
			String id = candidate.cve().getId();
			scores.put(id, score(positions.getOrDefault(id, List.of())));
		}

		List<Candidate> sorted = candidates.stream()
				.sorted(Comparator.comparingDouble((Candidate c) -> scores.get(c.cve().getId())).reversed()
						.thenComparing(Ranking.TIE_BREAKERS))
				.toList();
		List<FusedCve> fused = new ArrayList<>();
		for (Candidate candidate : sorted) {
			String id = candidate.cve().getId();
			int inTop = (int) positions.getOrDefault(id, List.of()).stream().filter(p -> p <= top).count();
			fused.add(new FusedCve(fused.size() + 1, id, scores.get(id), inTop));
		}
		return fused;
	}

	/** The sum of 1 / (K + position), from the best position, so the same positions always give the same double. */
	private static double score(List<Integer> positions) {
		return positions.stream().sorted().mapToDouble(p -> 1.0 / (K + p)).sum();
	}

	/**
	 * One CVE of the combined order.
	 *
	 * @param position from 1
	 * @param cveId    the CVE
	 * @param score    the sum of 1 / (60 + position) over the orders that score it; 0 if none does
	 * @param inTop    in how many orders it is among the first ones
	 */
	public record FusedCve(int position, String cveId, double score, int inTop) {
	}

}
