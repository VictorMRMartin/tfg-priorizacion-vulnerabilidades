package es.uclm.tfg.priorizacion.scenario.generator;

import java.time.LocalDate;

/**
 * One name of the NVD CPE dictionary, as saved in data/raw/nvd-cpe/.
 * @param version the version field of the name, e.g. 2.16.0, or "-" when it has none
 * @param created the day NVD added the name
 */
public record CpeEntry(String cpeName, String version, LocalDate created, boolean deprecated) {

	/** The entry of this name, with its version taken from the name. */
	public static CpeEntry of(String cpeName, LocalDate created, boolean deprecated) {
		String[] fields = cpeName.split("(?<!\\\\):");
		return new CpeEntry(cpeName, fields.length > 5 ? fields[5] : "-", created, deprecated);
	}

}
