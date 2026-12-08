package es.uclm.tfg.priorizacion.ranking;

import static es.uclm.tfg.priorizacion.ranking.SsvcDecision.ACT;
import static es.uclm.tfg.priorizacion.ranking.SsvcDecision.ATTEND;
import static es.uclm.tfg.priorizacion.ranking.SsvcDecision.TRACK;
import static es.uclm.tfg.priorizacion.ranking.SsvcDecision.TRACK_STAR;

import es.uclm.tfg.priorizacion.vulnerability.SsvcExploitation;
import es.uclm.tfg.priorizacion.vulnerability.SsvcTechnicalImpact;

/**
 * S4 (SSVC): CISA's decision tree (CISA Coordinator v2.0.3, as CERT/CC publishes it). Each row is one combination of
 * exploitation, automatable and technical impact; its three columns are mission and well-being low, medium and high.
 */
public final class SsvcTree {

	private static final SsvcDecision[][] TABLE = {
			// exploitation none
			{ TRACK, TRACK, TRACK }, // not automatable, partial
			{ TRACK, TRACK, TRACK_STAR }, // not automatable, total
			{ TRACK, TRACK, ATTEND }, // automatable, partial
			{ TRACK, TRACK, ATTEND }, // automatable, total
			// exploitation poc
			{ TRACK, TRACK, TRACK_STAR }, // not automatable, partial
			{ TRACK, TRACK_STAR, ATTEND }, // not automatable, total
			{ TRACK, TRACK, ATTEND }, // automatable, partial
			{ TRACK, TRACK_STAR, ATTEND }, // automatable, total
			// exploitation active
			{ TRACK, TRACK, ATTEND }, // not automatable, partial
			{ TRACK, ATTEND, ACT }, // not automatable, total
			{ ATTEND, ATTEND, ACT }, // automatable, partial
			{ ATTEND, ACT, ACT }, // automatable, total
	};

	private SsvcTree() {
	}

	public static SsvcDecision decide(SsvcExploitation exploitation, boolean automatable,
			SsvcTechnicalImpact technicalImpact, MissionWellbeing missionWellbeing) {
		int row = exploitation.ordinal() * 4 + (automatable ? 2 : 0) + technicalImpact.ordinal();
		return TABLE[row][missionWellbeing.ordinal()];
	}

}
