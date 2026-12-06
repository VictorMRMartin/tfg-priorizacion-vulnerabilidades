package es.uclm.tfg.priorizacion.risk;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.within;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import es.uclm.tfg.priorizacion.scenario.MageritLevel;
import es.uclm.tfg.priorizacion.vulnerability.CvssImpact;

/** S1-8: the impact of a CVE on a service, from the degradation of D2 and the value of the service. */
class ImpactTest {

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

}
