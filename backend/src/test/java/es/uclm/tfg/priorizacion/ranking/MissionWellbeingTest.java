package es.uclm.tfg.priorizacion.ranking;

import static es.uclm.tfg.priorizacion.scenario.MageritLevel.HIGH;
import static es.uclm.tfg.priorizacion.scenario.MageritLevel.LOW;
import static es.uclm.tfg.priorizacion.scenario.MageritLevel.MEDIUM;
import static es.uclm.tfg.priorizacion.scenario.MageritLevel.VERY_HIGH;
import static es.uclm.tfg.priorizacion.scenario.MageritLevel.VERY_LOW;
import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;

import org.junit.jupiter.api.Test;

import es.uclm.tfg.priorizacion.scenario.BusinessService;
import es.uclm.tfg.priorizacion.scenario.Exposure;
import es.uclm.tfg.priorizacion.scenario.MageritLevel;

/** S1-11: mission and well-being come from the highest MAGERIT value of the services the CVE reaches. */
class MissionWellbeingTest {

	@Test
	void aServiceValuedVeryLowOrLowGivesLow() {
		assertThat(MissionWellbeing.of(List.of(service(VERY_LOW, LOW, LOW)))).isEqualTo(MissionWellbeing.LOW);
	}

	@Test
	void aServiceValuedMediumGivesMedium() {
		assertThat(MissionWellbeing.of(List.of(service(LOW, MEDIUM, LOW)))).isEqualTo(MissionWellbeing.MEDIUM);
	}

	@Test
	void aServiceValuedHighOrVeryHighGivesHigh() {
		assertThat(MissionWellbeing.of(List.of(service(HIGH, LOW, LOW)))).isEqualTo(MissionWellbeing.HIGH);
		assertThat(MissionWellbeing.of(List.of(service(LOW, LOW, VERY_HIGH)))).isEqualTo(MissionWellbeing.HIGH);
	}

	@Test
	void theMostValuableServiceDecides() {
		assertThat(MissionWellbeing.of(List.of(service(LOW, LOW, LOW), service(MEDIUM, HIGH, LOW))))
				.isEqualTo(MissionWellbeing.HIGH);
	}

	@Test
	void withoutServicesItIsLow() {
		assertThat(MissionWellbeing.of(List.of())).isEqualTo(MissionWellbeing.LOW);
	}

	private static BusinessService service(MageritLevel c, MageritLevel i, MageritLevel d) {
		return new BusinessService("S99", "Servicio", c, i, d, Exposure.LAN);
	}

}
