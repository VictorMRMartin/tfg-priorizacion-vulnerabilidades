package es.uclm.tfg.priorizacion.web;

import java.time.LocalDate;
import java.util.Map;

import org.springframework.format.annotation.DateTimeFormat;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import es.uclm.tfg.priorizacion.control.VulnerabilityManagementMode;
import es.uclm.tfg.priorizacion.ranking.MarismaRiskStrategy;
import es.uclm.tfg.priorizacion.risk.Aggregation;
import es.uclm.tfg.priorizacion.risk.DimensionWeights;
import es.uclm.tfg.priorizacion.scenario.Exposure;

/** The order of the CVEs of a scenario with a strategy and its parameters (S1-9, RF-11 to RF-13). Answers JSON. */
@RestController
public class RankingController {

	private final RankingQuery query;

	public RankingController(RankingQuery query) {
		this.query = query;
	}

	/**
	 * GET /api/ranking?scenario=...&strategy=S1|S2|S3|S6: the CVEs of the scenario in the order of the strategy, as on
	 * day T (date=YYYY-MM-DD, the scenario's own if not given). S3 also takes risk=RESIDUAL|PURE,
	 * mode=CALCULATED|DECLARED (8.8), aggregation=MAX|WEIGHTED_SUM, weightC, weightI and weightA, and exposureDmz,
	 * exposureLan and exposureIsolated; the defaults are those of decisions D4, D5 and D8.
	 */
	@GetMapping("/api/ranking")
	public RankingView ranking(@RequestParam String scenario, @RequestParam String strategy,
			@RequestParam(required = false) @DateTimeFormat(iso = DateTimeFormat.ISO.DATE) LocalDate date,
			@RequestParam(defaultValue = "RESIDUAL") MarismaRiskStrategy.View risk,
			@RequestParam(defaultValue = "CALCULATED") VulnerabilityManagementMode mode,
			@RequestParam(defaultValue = "MAX") Aggregation aggregation,
			@RequestParam(defaultValue = "1") double weightC,
			@RequestParam(defaultValue = "1") double weightI,
			@RequestParam(defaultValue = "1") double weightA,
			@RequestParam(defaultValue = "1") double exposureDmz,
			@RequestParam(defaultValue = "0.5") double exposureLan,
			@RequestParam(defaultValue = "0.1") double exposureIsolated) {
		S3Parameters s3 = new S3Parameters(risk, mode, aggregation, new DimensionWeights(weightC, weightI, weightA),
				Map.of(Exposure.DMZ, exposureDmz, Exposure.LAN, exposureLan, Exposure.ISOLATED, exposureIsolated));
		return query.ranking(scenario, strategy, date, s3);
	}

}
