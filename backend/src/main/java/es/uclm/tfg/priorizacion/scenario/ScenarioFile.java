package es.uclm.tfg.priorizacion.scenario;

import java.time.LocalDate;
import java.util.List;

/**
 * Contents of a scenario file (escenario.json), as written by the generator or by hand.
 * Component names match the JSON keys, so Jackson fills it without extra configuration.
 */
public record ScenarioFile(
		String code,
		String name,
		String sector,
		LocalDate referenceDate,
		Long seed,
		List<AssetEntry> assets) {

	/** One asset of the scenario: a business function served by one product version (CPE). */
	public record AssetEntry(
			String code,
			String businessFunction,
			String assetType,
			String cpe,
			String version,
			String versionSource,
			Exposure exposure,
			MageritLevel confidentiality,
			MageritLevel integrity,
			MageritLevel availability,
			Criticality criticality) {
	}

}
