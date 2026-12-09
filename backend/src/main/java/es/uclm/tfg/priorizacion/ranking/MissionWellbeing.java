package es.uclm.tfg.priorizacion.ranking;

import java.util.Collection;

import es.uclm.tfg.priorizacion.scenario.BusinessService;
import es.uclm.tfg.priorizacion.scenario.Criticality;

/** S4 (SSVC): the "mission and well-being" point of CISA's tree. */
public enum MissionWellbeing {
	LOW, MEDIUM, HIGH;

	/**
	 * From the most valuable service the CVE reaches: its highest MAGERIT value (C, I or D). MB or B -> low, M ->
	 * medium, A or MA -> high. A CVE that reaches no service is low.
	 */
	public static MissionWellbeing of(Collection<BusinessService> services) {
		Criticality highest = Criticality.highest(services.stream().map(BusinessService::criticality).toList());
		if (highest == null) {
			return LOW;
		}
		return switch (highest) {
			case LOW -> LOW;
			case MEDIUM -> MEDIUM;
			case HIGH, CRITICAL -> HIGH;
		};
	}
}
