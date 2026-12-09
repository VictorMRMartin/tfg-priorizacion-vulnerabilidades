package es.uclm.tfg.priorizacion.control;

import java.util.Map;

import es.uclm.tfg.priorizacion.scenario.BusinessService;

/** The controls of the example scenario (ScenarioExamples.layered), for the tests that need them. */
public final class ControlExamples {

	/** The corporate web (S01) declares 8.8 at 60 %, 8.22 at 50 % and a WAF at 100 %; 8.5 is missing, so 0. */
	public static final Map<Control, Integer> WEB = Map.of(
			Control.VULNERABILITY_MANAGEMENT, 60,
			Control.NETWORK_SEGREGATION, 50,
			Control.WEB_APPLICATION_FIREWALL, 100);

	private ControlExamples() {
	}

	/** Saves the coverage of the corporate web; the example scenario must be saved first. */
	public static void declareWeb(BusinessService web, ControlCoverageRepository repository) {
		WEB.forEach((control, coverage) -> repository.save(new ControlCoverage(web, control, coverage)));
	}

}
