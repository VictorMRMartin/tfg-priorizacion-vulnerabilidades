package es.uclm.tfg.priorizacion.ranking;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import es.uclm.tfg.priorizacion.vulnerability.SsvcTechnicalImpact;

/**
 * S1-13: table 1 of CISA's BOD 26-04, its 16 cells. Rows: publicly exposed and in KEV; columns: CISA's points
 * "automatable" and "technical impact".
 */
class Bod2604Test {

	@ParameterizedTest(name = "exposed {0}, in KEV {1}, automatable {2}, {3} impact: {4}")
	@CsvSource({
			"true,  true,  true,  TOTAL,   THREE_DAYS_AND_FORENSIC_TRIAGE",
			"true,  true,  true,  PARTIAL, THREE_DAYS",
			"true,  true,  false, TOTAL,   THREE_DAYS_AND_FORENSIC_TRIAGE",
			"true,  true,  false, PARTIAL, FOURTEEN_DAYS",
			"true,  false, true,  TOTAL,   THREE_DAYS",
			"true,  false, true,  PARTIAL, FOURTEEN_DAYS",
			"true,  false, false, TOTAL,   FOURTEEN_DAYS",
			"true,  false, false, PARTIAL, SIXTY_DAYS",
			"false, true,  true,  TOTAL,   THREE_DAYS_AND_FORENSIC_TRIAGE",
			"false, true,  true,  PARTIAL, FOURTEEN_DAYS",
			"false, true,  false, TOTAL,   FOURTEEN_DAYS",
			"false, true,  false, PARTIAL, FOURTEEN_DAYS",
			"false, false, true,  TOTAL,   SIXTY_DAYS",
			"false, false, true,  PARTIAL, SIXTY_DAYS",
			"false, false, false, TOTAL,   NEXT_UPGRADE",
			"false, false, false, PARTIAL, NEXT_UPGRADE" })
	void theTableGivesTheDeadlineOfEachCell(boolean exposed, boolean inKev, boolean automatable,
			SsvcTechnicalImpact technicalImpact, Bod2604Deadline deadline) {
		assertThat(Bod2604.deadline(exposed, inKev, automatable, technicalImpact)).isEqualTo(deadline);
	}

}
