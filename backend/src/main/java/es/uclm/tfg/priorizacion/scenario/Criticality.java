package es.uclm.tfg.priorizacion.scenario;

import java.util.stream.Stream;

/** Asset criticality, derived from its MAGERIT C/I/D valuation. */
public enum Criticality {
	LOW, MEDIUM, HIGH, CRITICAL;

	/**
	 * Rule: the highest of C, I and D decides it. MB or B -> LOW, M -> MEDIUM, A -> HIGH, MA -> CRITICAL.
	 */
	public static Criticality of(MageritLevel confidentiality, MageritLevel integrity, MageritLevel availability) {
		MageritLevel highest = Stream.of(confidentiality, integrity, availability)
				.max(Enum::compareTo)
				.orElseThrow();
		return switch (highest) {
			case VERY_LOW, LOW -> LOW;
			case MEDIUM -> MEDIUM;
			case HIGH -> HIGH;
			case VERY_HIGH -> CRITICAL;
		};
	}
}
