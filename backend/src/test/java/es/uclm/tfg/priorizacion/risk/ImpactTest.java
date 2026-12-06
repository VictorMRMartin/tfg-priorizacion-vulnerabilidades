package es.uclm.tfg.priorizacion.risk;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.within;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import es.uclm.tfg.priorizacion.scenario.BusinessService;
import es.uclm.tfg.priorizacion.scenario.MageritLevel;
import es.uclm.tfg.priorizacion.scenario.ScenarioExamples;
import es.uclm.tfg.priorizacion.vulnerability.Cve;
import es.uclm.tfg.priorizacion.vulnerability.CvssImpact;

/** S1-8: the impact of a CVE on a service, from the degradation of D2 and the value of the service. */
class ImpactTest {

	private static final Cve X = RiskExamples.cve("CVE-2099-0001", CvssImpact.LOW, CvssImpact.LOW, CvssImpact.LOW);
	private static final Cve Y = RiskExamples.cve("CVE-2099-0002", CvssImpact.HIGH, CvssImpact.NONE, CvssImpact.NONE);

	private final BusinessService web = ScenarioExamples.layered().getServices().getFirst();

	/** D2: the CVSS impact of the CVE in a dimension degrades it 100 %, 40 % or 0 %. */
	@ParameterizedTest(name = "{0} -> {1}")
	@CsvSource({
			"HIGH, 1",
			"LOW, 0.4",
			"NONE, 0" })
	void theDegradationComesFromTheCvssImpact(CvssImpact cvss, double degradation) {
		assertThat(Impact.degradation(cvss)).isCloseTo(degradation, within(1e-9));
	}

	/** Decision 3: MAGERIT's very low to very high are 1 to 5, so the raw risk tops at 5 x 100 % x 1 x 1 x 100 = 500. */
	@ParameterizedTest(name = "{0} -> {1}")
	@CsvSource({
			"VERY_LOW, 1",
			"LOW, 2",
			"MEDIUM, 3",
			"HIGH, 4",
			"VERY_HIGH, 5" })
	void theValueOfADimensionGoesFrom1To5(MageritLevel level, int value) {
		assertThat(Impact.value(level)).isEqualTo(value);
	}

	/**
	 * D8 on the corporate web (C = M, I = A, D = A): X degrades the three dimensions a little, Y only confidentiality
	 * but fully. By default the worst dimension counts, so Y goes first: X = max(1.2, 1.6, 1.6) = 1.6, Y = 3.
	 */
	@Test
	void byDefaultTheImpactIsThatOfTheWorstDimension() {
		assertThat(Impact.of(X, web, Aggregation.MAX, DimensionWeights.EQUAL)).isCloseTo(1.6, within(1e-9));
		assertThat(Impact.of(Y, web, Aggregation.MAX, DimensionWeights.EQUAL)).isCloseTo(3, within(1e-9));
	}

	/**
	 * D8, the panel option: the weighted sum, divided by the sum of the weights so it still tops at 5. With equal
	 * weights X = (1.2 + 1.6 + 1.6) / 3 = 1.467 overtakes Y = 3 / 3 = 1; with D weighing double, X = 6 / 4 = 1.5 and
	 * Y = 3 / 4 = 0.75.
	 */
	@Test
	void withTheWeightedSumACveThatDamagesTheThreeDimensionsALittleCanOvertakeOneThatDamagesOnlyOne() {
		assertThat(Impact.of(X, web, Aggregation.WEIGHTED_SUM, DimensionWeights.EQUAL)).isCloseTo(4.4 / 3,
				within(1e-9));
		assertThat(Impact.of(Y, web, Aggregation.WEIGHTED_SUM, DimensionWeights.EQUAL)).isCloseTo(1, within(1e-9));

		DimensionWeights availabilityDouble = new DimensionWeights(1, 1, 2);
		assertThat(Impact.of(X, web, Aggregation.WEIGHTED_SUM, availabilityDouble)).isCloseTo(1.5, within(1e-9));
		assertThat(Impact.of(Y, web, Aggregation.WEIGHTED_SUM, availabilityDouble)).isCloseTo(0.75, within(1e-9));
	}

}
