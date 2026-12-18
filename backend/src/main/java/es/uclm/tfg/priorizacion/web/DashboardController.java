package es.uclm.tfg.priorizacion.web;

import java.time.LocalDate;

import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** The dashboard of a catalogue (S2-2, RF-36). Answers JSON. */
@RestController
public class DashboardController {

	private final DashboardQuery query;

	public DashboardController(DashboardQuery query) {
		this.query = query;
	}

	/**
	 * GET /api/dashboard?scenario=...: the indicators, the first 10 CVEs of S1 to S6 with their parameters by default
	 * and the first 10 of the six combined, as on day T (date=YYYY-MM-DD, the catalogue's own if not given).
	 * targetLevel (1 to 10, 5 by default as in the panel) is the MARISMA level of the indicator "above the target".
	 */
	@GetMapping("/api/dashboard")
	public DashboardView dashboard(@RequestParam String scenario,
			@RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate date,
			@RequestParam(defaultValue = "5") int targetLevel) {
		return query.dashboard(scenario, date, targetLevel);
	}

}
