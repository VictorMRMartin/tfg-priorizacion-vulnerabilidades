package es.uclm.tfg.priorizacion.scenario;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;

class CriticalityTest {

	@Test
	void theHighestDimensionDecides() {
		assertThat(Criticality.of(MageritLevel.HIGH, MageritLevel.HIGH, MageritLevel.VERY_HIGH))
				.isEqualTo(Criticality.CRITICAL);
		assertThat(Criticality.of(MageritLevel.MEDIUM, MageritLevel.HIGH, MageritLevel.HIGH))
				.isEqualTo(Criticality.HIGH);
		assertThat(Criticality.of(MageritLevel.LOW, MageritLevel.MEDIUM, MageritLevel.MEDIUM))
				.isEqualTo(Criticality.MEDIUM);
	}

	@Test
	void veryLowAndLowAreBothLow() {
		assertThat(Criticality.of(MageritLevel.VERY_LOW, MageritLevel.VERY_LOW, MageritLevel.LOW))
				.isEqualTo(Criticality.LOW);
	}

	@Test
	void readsTheMageritLetters() {
		assertThat(MageritLevel.fromCode("MB")).isEqualTo(MageritLevel.VERY_LOW);
		assertThat(MageritLevel.fromCode("b")).isEqualTo(MageritLevel.LOW);
		assertThat(MageritLevel.fromCode("M")).isEqualTo(MageritLevel.MEDIUM);
		assertThat(MageritLevel.fromCode("A")).isEqualTo(MageritLevel.HIGH);
		assertThat(MageritLevel.fromCode("MA")).isEqualTo(MageritLevel.VERY_HIGH);
		assertThatThrownBy(() -> MageritLevel.fromCode("X")).isInstanceOf(IllegalArgumentException.class);
	}

}
