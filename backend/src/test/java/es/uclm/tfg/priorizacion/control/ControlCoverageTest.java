package es.uclm.tfg.priorizacion.control;

import static es.uclm.tfg.priorizacion.control.Control.SECURE_AUTHENTICATION;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;

import es.uclm.tfg.priorizacion.scenario.BusinessService;
import es.uclm.tfg.priorizacion.scenario.ScenarioExamples;

/** S1-7: the coverage of a control on a service goes from 0 to 100 %. */
class ControlCoverageTest {

	private final BusinessService web = ScenarioExamples.layered().getServices().getFirst();

	/** Acceptance criterion: a coverage goes from 0 to 100 %. */
	@Test
	void aCoverageOutside0To100IsRejected() {
		assertThatThrownBy(() -> new ControlCoverage(web, SECURE_AUTHENTICATION, 101))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("8.5")
				.hasMessageContaining("S01");
		assertThatThrownBy(() -> new ControlCoverage(web, SECURE_AUTHENTICATION, -1))
				.isInstanceOf(IllegalArgumentException.class);
	}

	@Test
	void aRejectedChangeKeepsTheCoverageItHad() {
		ControlCoverage coverage = new ControlCoverage(web, SECURE_AUTHENTICATION, 0);
		coverage.change(100);

		assertThatThrownBy(() -> coverage.change(150)).isInstanceOf(IllegalArgumentException.class);
		assertThat(coverage.getCoverage()).isEqualTo(100);
	}

}
