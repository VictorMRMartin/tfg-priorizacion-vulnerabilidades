package es.uclm.tfg.priorizacion.web;

import static java.util.stream.Collectors.groupingBy;
import static java.util.stream.Collectors.mapping;
import static java.util.stream.Collectors.toList;
import static java.util.stream.Collectors.toMap;

import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;

import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import es.uclm.tfg.priorizacion.control.Control;
import es.uclm.tfg.priorizacion.control.ControlCoverage;
import es.uclm.tfg.priorizacion.control.ControlCoverageRepository;
import es.uclm.tfg.priorizacion.control.ServiceControls;
import es.uclm.tfg.priorizacion.control.VulnerabilityManagementMode;
import es.uclm.tfg.priorizacion.ranking.Bod2604Strategy;
import es.uclm.tfg.priorizacion.ranking.Candidate;
import es.uclm.tfg.priorizacion.ranking.Candidates;
import es.uclm.tfg.priorizacion.ranking.EpssOnlyStrategy;
import es.uclm.tfg.priorizacion.ranking.MarismaRiskStrategy;
import es.uclm.tfg.priorizacion.ranking.PrioritizationStrategy;
import es.uclm.tfg.priorizacion.ranking.RankedCve;
import es.uclm.tfg.priorizacion.ranking.Ranking;
import es.uclm.tfg.priorizacion.ranking.SeverityByEpssStrategy;
import es.uclm.tfg.priorizacion.ranking.SeverityStrategy;
import es.uclm.tfg.priorizacion.ranking.SsvcStrategy;
import es.uclm.tfg.priorizacion.resolution.Resolutions;
import es.uclm.tfg.priorizacion.risk.MarismaRiskEngine;
import es.uclm.tfg.priorizacion.risk.RiskParameters;
import es.uclm.tfg.priorizacion.scenario.BusinessService;
import es.uclm.tfg.priorizacion.scenario.BusinessServiceRepository;
import es.uclm.tfg.priorizacion.scenario.Scenario;
import es.uclm.tfg.priorizacion.scenario.ScenarioRepository;
import es.uclm.tfg.priorizacion.vulnerability.Cve;
import es.uclm.tfg.priorizacion.vulnerability.EpssScoreRepository;
import es.uclm.tfg.priorizacion.vulnerability.Finding;
import es.uclm.tfg.priorizacion.vulnerability.FindingRepository;
import es.uclm.tfg.priorizacion.vulnerability.KevEntryRepository;

/**
 * The order of the pending CVEs of a scenario (S1-9; without the resolved ones since S3-2): reads the findings, their EPSS of day T, KEV and the controls of each
 * service, and ranks them with the strategy asked for, or with several at once for the dashboard (S2-2). In a
 * read-only transaction, so the lazy links (service ->
 * components -> the layers under them) can be followed.
 */
@Service
@Transactional(readOnly = true)
public class RankingQuery {

	private final ScenarioRepository scenarioRepository;
	private final BusinessServiceRepository serviceRepository;
	private final FindingRepository findingRepository;
	private final EpssScoreRepository epssRepository;
	private final KevEntryRepository kevRepository;
	private final ControlCoverageRepository coverageRepository;
	private final Resolutions resolutions;

	public RankingQuery(ScenarioRepository scenarioRepository, BusinessServiceRepository serviceRepository,
			FindingRepository findingRepository, EpssScoreRepository epssRepository, KevEntryRepository kevRepository,
			ControlCoverageRepository coverageRepository, Resolutions resolutions) {
		this.scenarioRepository = scenarioRepository;
		this.serviceRepository = serviceRepository;
		this.findingRepository = findingRepository;
		this.epssRepository = epssRepository;
		this.kevRepository = kevRepository;
		this.coverageRepository = coverageRepository;
		this.resolutions = resolutions;
	}

	/**
	 * @param strategyId S1 to S6
	 * @param date T; the reference date of the scenario if null
	 * @param s3 the parameters of S3; only used with S3
	 * @throws ResponseStatusException 404 if the scenario does not exist, 400 for an unknown strategy or without T
	 */
	public RankingView ranking(String scenarioCode, String strategyId, LocalDate date, S3Parameters s3) {
		return rankings(scenarioCode, List.of(strategyId), date, s3).views().getFirst();
	}

	/**
	 * The same CVEs in the order of several strategies, reading the scenario once (S2-2, the dashboard).
	 *
	 * @param strategyIds S1 to S6, in the order wanted
	 * @throws ResponseStatusException as {@link #ranking}
	 */
	public Rankings rankings(String scenarioCode, List<String> strategyIds, LocalDate date, S3Parameters s3) {
		Scenario scenario = scenarioRepository.findByCode(scenarioCode)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "No scenario '" + scenarioCode + "'"));
		LocalDate referenceDate = date != null ? date : scenario.getReferenceDate();
		if (referenceDate == null) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "No reference date: give one with date=");
		}
		List<BusinessService> services = serviceRepository.findByScenarioCodeOrderByCode(scenarioCode);
		List<Finding> findings = resolutions.pending(scenarioCode,
				findingRepository.findByComponentScenarioId(scenario.getId()));
		Set<String> cveIds = findings.stream().map(f -> f.getCve().getId()).collect(Collectors.toSet());

		List<Candidate> candidates = Candidates.of(services, findings,
				cveIds.isEmpty() ? List.of() : epssRepository.findLastUpTo(referenceDate, cveIds),
				kevRepository.findAllById(cveIds), referenceDate);
		Map<String, Candidate> byId = candidates.stream().collect(toMap(c -> c.cve().getId(), Function.identity()));

		List<RankingView> views = new ArrayList<>();
		List<List<RankedCve>> orders = new ArrayList<>();
		for (String strategyId : strategyIds) {
			PrioritizationStrategy strategy = strategy(strategyId, referenceDate, s3, scenarioCode, services, findings);
			List<RankedCve> order = Ranking.of(strategy, candidates);
			List<RankingView.Row> rows = order.stream()
					.map(ranked -> RankingView.Row.of(ranked, byId.get(ranked.cveId()), strategy))
					.toList();
			orders.add(order);
			views.add(new RankingView(scenarioCode, strategy.id(), strategy.name(), referenceDate, rows));
		}
		return new Rankings(referenceDate, candidates, views, orders);
	}

	/**
	 * What {@link #rankings} gives: the views as GET /api/ranking answers them, and the orders and the candidates
	 * behind them, to combine the orders.
	 *
	 * @param referenceDate day T
	 * @param candidates    the pending CVEs published before T
	 * @param views         one per strategy, in the order asked for
	 * @param orders        the same, as the ranking package gives them
	 */
	public record Rankings(LocalDate referenceDate, List<Candidate> candidates, List<RankingView> views,
			List<List<RankedCve>> orders) {
	}

	private PrioritizationStrategy strategy(String id, LocalDate referenceDate, S3Parameters s3, String scenarioCode,
			List<BusinessService> services, List<Finding> findings) {
		return switch (id.toUpperCase()) {
			case "S1" -> new SeverityStrategy();
			case "S2" -> new SeverityByEpssStrategy();
			case "S3" -> new MarismaRiskStrategy(new MarismaRiskEngine(s3.riskParameters(referenceDate)),
					controls(scenarioCode, services, findings, s3.mode()), s3.view());
			case "S4" -> new SsvcStrategy(referenceDate);
			case "S5" -> new Bod2604Strategy(referenceDate);
			case "S6" -> new EpssOnlyStrategy();
			default -> throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
					"Unknown strategy '" + id + "' (S1 to S6)");
		};
	}

	/** The controls of every service, with 8.8 counted as the mode says (as GET /api/scenarios/{s}/controls). */
	private Map<String, ServiceControls> controls(String scenarioCode, List<BusinessService> services,
			List<Finding> findings, VulnerabilityManagementMode mode) {
		Map<String, Map<Control, Integer>> declared = coverageRepository.findByServiceScenarioCode(scenarioCode).stream()
				.collect(groupingBy(c -> c.getService().getCode(),
						toMap(ControlCoverage::getControl, ControlCoverage::getCoverage)));
		Map<String, List<Cve>> openCves = findings.stream()
				.collect(groupingBy(f -> f.getComponent().getCode(), mapping(Finding::getCve, toList())));
		return services.stream().collect(toMap(BusinessService::getCode, service -> ServiceControls.of(service,
				declared.getOrDefault(service.getCode(), Map.of()), openCves, mode)));
	}

}
