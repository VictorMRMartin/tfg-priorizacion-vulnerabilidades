package es.uclm.tfg.priorizacion.ranking;

import static es.uclm.tfg.priorizacion.ranking.Bod2604Deadline.FOURTEEN_DAYS;
import static es.uclm.tfg.priorizacion.ranking.Bod2604Deadline.NEXT_UPGRADE;
import static es.uclm.tfg.priorizacion.ranking.Bod2604Deadline.SIXTY_DAYS;
import static es.uclm.tfg.priorizacion.ranking.Bod2604Deadline.THREE_DAYS;
import static es.uclm.tfg.priorizacion.ranking.Bod2604Deadline.THREE_DAYS_AND_FORENSIC_TRIAGE;

import es.uclm.tfg.priorizacion.vulnerability.SsvcTechnicalImpact;

/**
 * S5 (BOD 26-04): table 1 of CISA's Binding Operational Directive 26-04, laid out as CISA publishes it. Rows: publicly
 * exposed and in KEV; columns: automatable with total impact, automatable with partial, not automatable with total,
 * not automatable with partial.
 */
public final class Bod2604 {

	private static final Bod2604Deadline[][] TABLE = {
			{ THREE_DAYS_AND_FORENSIC_TRIAGE, THREE_DAYS, THREE_DAYS_AND_FORENSIC_TRIAGE, FOURTEEN_DAYS }, // exposed, KEV
			{ THREE_DAYS, FOURTEEN_DAYS, FOURTEEN_DAYS, SIXTY_DAYS }, // exposed, not in KEV
			{ THREE_DAYS_AND_FORENSIC_TRIAGE, FOURTEEN_DAYS, FOURTEEN_DAYS, FOURTEEN_DAYS }, // not exposed, KEV
			{ SIXTY_DAYS, SIXTY_DAYS, NEXT_UPGRADE, NEXT_UPGRADE }, // not exposed, not in KEV
	};

	private Bod2604() {
	}

	public static Bod2604Deadline deadline(boolean exposed, boolean inKev, boolean automatable,
			SsvcTechnicalImpact technicalImpact) {
		int row = (exposed ? 0 : 2) + (inKev ? 0 : 1);
		int column = (automatable ? 0 : 2) + (technicalImpact == SsvcTechnicalImpact.TOTAL ? 0 : 1);
		return TABLE[row][column];
	}

}
