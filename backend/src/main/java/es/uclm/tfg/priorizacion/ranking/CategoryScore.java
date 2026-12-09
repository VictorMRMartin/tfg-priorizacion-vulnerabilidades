package es.uclm.tfg.priorizacion.ranking;

import java.util.Optional;
import java.util.OptionalDouble;

/**
 * The score of the strategies that decide by category, S4 (SSVC) and S5 (BOD 26-04): the category's place (0 the
 * least urgent) times 10, plus the EPSS (0 to 1), so the EPSS only orders within each category.
 */
final class CategoryScore {

	private CategoryScore() {
	}

	/** Empty if the CVE has no category (it lacks the data). */
	static OptionalDouble of(Optional<? extends Enum<?>> category, Candidate candidate) {
		return category
				.map(c -> OptionalDouble.of(c.ordinal() * 10 + candidate.exploitation().epssOrZero().doubleValue()))
				.orElse(OptionalDouble.empty());
	}

}
