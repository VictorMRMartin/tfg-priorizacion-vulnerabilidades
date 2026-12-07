package es.uclm.tfg.priorizacion.ranking;

import java.util.Map;
import java.util.Optional;
import java.util.OptionalDouble;

import es.uclm.tfg.priorizacion.control.ServiceControls;
import es.uclm.tfg.priorizacion.control.VulnerabilityManagementMode;
import es.uclm.tfg.priorizacion.risk.CveInComponent;
import es.uclm.tfg.priorizacion.risk.MarismaRiskEngine;
import es.uclm.tfg.priorizacion.risk.RiskResult;
import es.uclm.tfg.priorizacion.scenario.BusinessService;
import es.uclm.tfg.priorizacion.scenario.Component;

/**
 * S3 (riesgo MARISMA): the residual risk of S1-8, rescaled to 1-500. A CVE that reaches several services gets the
 * highest of its risks (D6, decision 5). It is ordered by the continuous value, not by the level, which would tie
 * many CVEs.
 */
public class MarismaRiskStrategy implements PrioritizationStrategy {

	/** Which risk orders: the residual one by default, or the pure one (a panel option). */
	public enum View {
		RESIDUAL, PURE
	}

	/** A service nobody has declared controls for: nothing lowers its risk. */
	private static final ServiceControls NO_CONTROLS = new ServiceControls(Map.of(), 100,
			VulnerabilityManagementMode.CALCULATED);

	private final MarismaRiskEngine engine;
	private final Map<String, ServiceControls> controlsByService;
	private final View view;

	/** Ordered by the residual risk. */
	public MarismaRiskStrategy(MarismaRiskEngine engine, Map<String, ServiceControls> controlsByService) {
		this(engine, controlsByService, View.RESIDUAL);
	}

	/**
	 * @param engine the engine with the parameters of the panel
	 * @param controlsByService the controls of each service, by service code
	 * @param view the residual or the pure risk
	 */
	public MarismaRiskStrategy(MarismaRiskEngine engine, Map<String, ServiceControls> controlsByService, View view) {
		this.engine = engine;
		this.controlsByService = Map.copyOf(controlsByService);
		this.view = view;
	}

	@Override
	public String id() {
		return "S3";
	}

	@Override
	public String name() {
		return "riesgo MARISMA";
	}

	/** The highest risk of the CVE among the services it reaches, through each component it was found in. */
	@Override
	public OptionalDouble score(Candidate candidate) {
		return candidate.services().stream()
				.flatMap(service -> candidate.components().stream()
						.filter(component -> service.allComponents().contains(component))
						.map(component -> risk(candidate, component, service)))
				.flatMap(Optional::stream)
				.mapToDouble(result -> (view == View.PURE ? result.pure() : result.residual()).rescaled())
				.max();
	}

	private Optional<RiskResult> risk(Candidate candidate, Component component, BusinessService service) {
		CveInComponent found = new CveInComponent(candidate.cve(), component, candidate.exploitation());
		return engine.risk(found, service, controlsByService.getOrDefault(service.getCode(), NO_CONTROLS));
	}

}
