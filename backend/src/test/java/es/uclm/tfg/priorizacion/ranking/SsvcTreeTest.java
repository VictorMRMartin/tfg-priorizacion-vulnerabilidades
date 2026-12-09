package es.uclm.tfg.priorizacion.ranking;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import es.uclm.tfg.priorizacion.vulnerability.SsvcExploitation;
import es.uclm.tfg.priorizacion.vulnerability.SsvcTechnicalImpact;

/**
 * S1-11: CISA's SSVC tree, its 36 combinations as CERT/CC publishes them (CISA Coordinator v2.0.3,
 * https://github.com/CERTCC/SSVC/blob/main/docs/ssvc-calc/CISA-Coordinator.json).
 */
class SsvcTreeTest {

	@ParameterizedTest(name = "{0}, automatable {1}, {2} impact, mission and well-being {3}: {4}")
	@CsvSource({
			"NONE,   false, PARTIAL, LOW,    TRACK",
			"NONE,   false, PARTIAL, MEDIUM, TRACK",
			"NONE,   false, PARTIAL, HIGH,   TRACK",
			"NONE,   false, TOTAL,   LOW,    TRACK",
			"NONE,   false, TOTAL,   MEDIUM, TRACK",
			"NONE,   false, TOTAL,   HIGH,   TRACK_STAR",
			"NONE,   true,  PARTIAL, LOW,    TRACK",
			"NONE,   true,  PARTIAL, MEDIUM, TRACK",
			"NONE,   true,  PARTIAL, HIGH,   ATTEND",
			"NONE,   true,  TOTAL,   LOW,    TRACK",
			"NONE,   true,  TOTAL,   MEDIUM, TRACK",
			"NONE,   true,  TOTAL,   HIGH,   ATTEND",
			"POC,    false, PARTIAL, LOW,    TRACK",
			"POC,    false, PARTIAL, MEDIUM, TRACK",
			"POC,    false, PARTIAL, HIGH,   TRACK_STAR",
			"POC,    false, TOTAL,   LOW,    TRACK",
			"POC,    false, TOTAL,   MEDIUM, TRACK_STAR",
			"POC,    false, TOTAL,   HIGH,   ATTEND",
			"POC,    true,  PARTIAL, LOW,    TRACK",
			"POC,    true,  PARTIAL, MEDIUM, TRACK",
			"POC,    true,  PARTIAL, HIGH,   ATTEND",
			"POC,    true,  TOTAL,   LOW,    TRACK",
			"POC,    true,  TOTAL,   MEDIUM, TRACK_STAR",
			"POC,    true,  TOTAL,   HIGH,   ATTEND",
			"ACTIVE, false, PARTIAL, LOW,    TRACK",
			"ACTIVE, false, PARTIAL, MEDIUM, TRACK",
			"ACTIVE, false, PARTIAL, HIGH,   ATTEND",
			"ACTIVE, false, TOTAL,   LOW,    TRACK",
			"ACTIVE, false, TOTAL,   MEDIUM, ATTEND",
			"ACTIVE, false, TOTAL,   HIGH,   ACT",
			"ACTIVE, true,  PARTIAL, LOW,    ATTEND",
			"ACTIVE, true,  PARTIAL, MEDIUM, ATTEND",
			"ACTIVE, true,  PARTIAL, HIGH,   ACT",
			"ACTIVE, true,  TOTAL,   LOW,    ATTEND",
			"ACTIVE, true,  TOTAL,   MEDIUM, ACT",
			"ACTIVE, true,  TOTAL,   HIGH,   ACT" })
	void theTreeGivesCisasDecisionForEachCombination(SsvcExploitation exploitation, boolean automatable,
			SsvcTechnicalImpact technicalImpact, MissionWellbeing missionWellbeing, SsvcDecision decision) {
		assertThat(SsvcTree.decide(exploitation, automatable, technicalImpact, missionWellbeing)).isEqualTo(decision);
	}

}
