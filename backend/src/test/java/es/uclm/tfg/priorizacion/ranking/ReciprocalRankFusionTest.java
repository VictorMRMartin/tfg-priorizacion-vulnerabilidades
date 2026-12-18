package es.uclm.tfg.priorizacion.ranking;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.within;

import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import es.uclm.tfg.priorizacion.ranking.ReciprocalRankFusion.FusedCve;

/** S2-2: the combined order of the dashboard, with orders written here so the sums can be checked by hand. */
class ReciprocalRankFusionTest {

	private final RankingExamples examples = new RankingExamples();
	private final Candidate a = examples.a();
	private final Candidate b = examples.b();
	private final Candidate c = examples.c();

	/**
	 * First order A, B, C; second order C, A and B without data. A = 1/61 + 1/62 = 0.032522; C = 1/63 + 1/61 =
	 * 0.032266; B = 1/62 = 0.016129, as B adds nothing from the order that cannot score it.
	 */
	@Test
	void eachOrderAddsOneOverSixtyPlusThePosition() {
		List<FusedCve> fused = ReciprocalRankFusion.of(
				List.of(order("A", "B", "C"), order("C", "A", null, "B")), List.of(a, b, c), 10);

		assertThat(fused).extracting(FusedCve::cveId).containsExactly(a.cve().getId(), c.cve().getId(), b.cve().getId());
		assertThat(fused).extracting(FusedCve::position).containsExactly(1, 2, 3);
		assertThat(fused.get(0).score()).isCloseTo(0.032522, within(1e-6));
		assertThat(fused.get(1).score()).isCloseTo(0.032266, within(1e-6));
		assertThat(fused.get(2).score()).isCloseTo(0.016129, within(1e-6));
	}

	/** With a top of 1: A is first only in the first order, C only in the second and B in none. */
	@Test
	void itCountsInHowManyTopsEachCveIs() {
		List<FusedCve> fused = ReciprocalRankFusion.of(
				List.of(order("A", "B", "C"), order("C", "A", null, "B")), List.of(a, b, c), 1);

		assertThat(fused).extracting(FusedCve::inTop).containsExactly(1, 1, 0);
	}

	/**
	 * A tie follows RF-16: A first and B second in one order, the other way round in the other, so both add 1/61 +
	 * 1/62. B reaches two services and A one, so B goes first.
	 */
	@Test
	void aTieFollowsTheTieBreakersOfEveryOrder() {
		List<FusedCve> fused = ReciprocalRankFusion.of(List.of(order("A", "B"), order("B", "A")), List.of(a, b), 10);

		assertThat(fused).extracting(FusedCve::cveId).containsExactly(b.cve().getId(), a.cve().getId());
		assertThat(fused.get(0).score()).isEqualTo(fused.get(1).score());
	}

	/** A CVE no order can score keeps a place, at the end, with 0. */
	@Test
	void aCveNoOrderScoresGoesAtTheEndWithZero() {
		List<FusedCve> fused = ReciprocalRankFusion.of(List.of(order("A", null, "B")), List.of(a, b), 10);

		assertThat(fused).extracting(FusedCve::cveId).containsExactly(a.cve().getId(), b.cve().getId());
		assertThat(fused.get(1).score()).isZero();
		assertThat(fused.get(1).inTop()).isZero();
	}

	/**
	 * An order of the example CVEs by letter, from position 1; the letters after a null are the ones the strategy
	 * could not score, at the end.
	 */
	private static List<RankedCve> order(String... letters) {
		List<RankedCve> order = new ArrayList<>();
		boolean noData = false;
		for (String letter : letters) {
			if (letter == null) {
				noData = true;
				continue;
			}
			order.add(new RankedCve(order.size() + 1, "CVE-2099-000" + letter, noData ? null : 1.0));
		}
		return order;
	}

}
