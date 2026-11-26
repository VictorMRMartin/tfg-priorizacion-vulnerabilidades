package es.uclm.tfg.priorizacion.scenario.generator;

import java.time.LocalDate;
import java.util.List;

import es.uclm.tfg.priorizacion.scenario.Exposure;

/**
 * scenarios/sectores/&lt;sector&gt;.json, written by hand: the functions of a sector, with the exposure and the
 * MAGERIT valuation (MB, B, M, A, MA) of each one.
 * @param patchDelayMonths each product takes the highest version released up to T minus this many months
 */
public record SectorTemplate(
		String description,
		String code,
		String name,
		String sector,
		LocalDate referenceDate,
		Long seed,
		Integer patchDelayMonths,
		List<TemplateFunction> functions) {

	public record TemplateFunction(String function, Exposure exposure, String c, String i, String d) {
	}

}
