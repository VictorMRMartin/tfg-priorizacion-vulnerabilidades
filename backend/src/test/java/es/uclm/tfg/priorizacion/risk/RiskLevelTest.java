package es.uclm.tfg.priorizacion.risk;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.within;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * S1-8: the ten risk levels of the MARISMA metrics. Level n goes up to a^n, with a = 500^(1/10) = 1.8616; the
 * limits are worked out by hand in notas/s1-8-preparacion-tdd.md.
 */
class RiskLevelTest {

	@ParameterizedTest(name = "risk {0} -> level {1}")
	@CsvSource({
			"1, 1",
			"1.86, 1",
			"2, 2",
			"40.92, 6",
			"41.7, 7",
			"268, 9",
			"269, 10",
			"500, 10" })
	void theLevelIsTheLogarithmInBaseAOfTheRiskRoundedUp(double risk, int level) {
		assertThat(RiskLevel.of(risk)).isEqualTo(level);
	}

	/** Decision 4: the risk goes from 0-500 to 1-500 in a straight line, so low risks do not tie at 1. */
	@ParameterizedTest(name = "raw {0} -> {1}")
	@CsvSource({
			"0, 1",
			"40, 40.92",
			"500, 500" })
	void theRawRiskIsRescaledLinearlyFrom1To500(double raw, double rescaled) {
		assertThat(RiskLevel.rescale(raw)).isCloseTo(rescaled, within(1e-9));
	}

}
