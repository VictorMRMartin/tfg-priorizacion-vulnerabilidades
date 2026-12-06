package es.uclm.tfg.priorizacion.control;

import java.math.BigDecimal;
import java.util.List;
import java.util.Map;

import es.uclm.tfg.priorizacion.scenario.BusinessService;
import es.uclm.tfg.priorizacion.scenario.Component;
import es.uclm.tfg.priorizacion.vulnerability.Cve;

/**
 * The coverage of every control on one service, as the risk calculation uses it (S1-7).
 *
 * @param declared what the organisation says it applies, 0-100 % per control (a missing control is 0)
 * @param calculatedVulnerabilityManagement the coverage of 8.8 computed from the open CVEs: the share of the
 *        service's components, every layer included, with no open high or critical CVE (CVSS 7.0 or more)
 * @param mode how the coverage of 8.8 counts for the risk
 */
public record ServiceControls(
		Map<Control, Integer> declared,
		int calculatedVulnerabilityManagement,
		VulnerabilityManagementMode mode) {

	/** CVSS 3.x and 4.0 call a score of 7.0 or more high (and 9.0 or more critical). */
	static final BigDecimal HIGH = new BigDecimal("7.0");

	public ServiceControls {
		declared = Map.copyOf(declared);
	}

	/**
	 * @param declared control -> the coverage the organisation declares for this service
	 * @param openCves component code -> the CVEs found in it and not fixed yet
	 */
	public static ServiceControls of(BusinessService service, Map<Control, Integer> declared,
			Map<String, List<Cve>> openCves, VulnerabilityManagementMode mode) {
		List<Component> components = service.allComponents();
		long withoutHighCves = components.stream()
				.filter(c -> openCves.getOrDefault(c.getCode(), List.of()).stream().noneMatch(ServiceControls::isHigh))
				.count();
		int calculated = components.isEmpty() ? 100 : (int) Math.round(100.0 * withoutHighCves / components.size());
		return new ServiceControls(declared, calculated, mode);
	}

	public int declared(Control control) {
		return declared.getOrDefault(control, 0);
	}

	/** The coverage that lowers the risk: what the organisation declares, except 8.8 in CALCULATED mode (0). */
	public int effective(Control control) {
		if (control == Control.VULNERABILITY_MANAGEMENT && mode == VulnerabilityManagementMode.CALCULATED) {
			return 0;
		}
		return declared(control);
	}

	private static boolean isHigh(Cve cve) {
		return cve.getCvssScore() != null && cve.getCvssScore().compareTo(HIGH) >= 0;
	}

}
