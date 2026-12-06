package es.uclm.tfg.priorizacion.control;

import java.util.EnumSet;
import java.util.Set;

import es.uclm.tfg.priorizacion.scenario.Component;
import es.uclm.tfg.priorizacion.vulnerability.AttackVector;
import es.uclm.tfg.priorizacion.vulnerability.Cve;
import es.uclm.tfg.priorizacion.vulnerability.CvssImpact;

/**
 * The controls of the MVP (S1-7, decision D5) and the control x threat matrix: the threats each control slows
 * down, and the CVEs and components it counts on. The organisation says how much of each control it applies to
 * each service (ControlCoverage, 0-100 %); as in MARISMA, the vulnerability to a threat is what the controls leave
 * uncovered.
 */
public enum Control {

	/** ISO/IEC 27001:2022 8.8: every threat a known CVE brings. Its coverage has two modes (VulnerabilityManagementMode). */
	VULNERABILITY_MANAGEMENT("8.8", "Gestión de las vulnerabilidades técnicas", EnumSet.allOf(Threat.class), null) {
		@Override
		public boolean countsOn(Cve cve, Component component) {
			return true;
		}
	},

	/** ISO/IEC 27001:2022 8.22: unauthorised access from outside the asset's network. */
	NETWORK_SEGREGATION("8.22", "Segregación de redes", EnumSet.of(Threat.UNAUTHORISED_ACCESS),
			"La CVE se explota desde la red (vector N o A)") {
		@Override
		public boolean countsOn(Cve cve, Component component) {
			return cve.getAttackVector() == AttackVector.NETWORK || cve.getAttackVector() == AttackVector.ADJACENT;
		}
	},

	/** ISO/IEC 27001:2022 8.5: the CVEs an attacker needs an account for (privileges L or H in CVSS). */
	SECURE_AUTHENTICATION("8.5", "Autenticación segura", EnumSet.allOf(Threat.class),
			"La CVE pide una cuenta (privilegios L o H)") {
		@Override
		public boolean countsOn(Cve cve, Component component) {
			return cve.getPrivilegesRequired() == CvssImpact.LOW || cve.getPrivilegesRequired() == CvssImpact.HIGH;
		}
	},

	/** Web application firewall: a technical measure, not an annex A control. Attacks on web applications. */
	WEB_APPLICATION_FIREWALL("WAF", "Cortafuegos de aplicaciones web", EnumSet.allOf(Threat.class),
			"Solo en aplicaciones web") {
		@Override
		public boolean countsOn(Cve cve, Component component) {
			return component.isWebApplication();
		}
	};

	private final String code;
	private final String label;
	private final Set<Threat> threats;
	private final String onlyWhen;

	Control(String code, String label, Set<Threat> threats, String onlyWhen) {
		this.code = code;
		this.label = label;
		this.threats = threats;
		this.onlyWhen = onlyWhen;
	}

	/** One cell of the control x threat matrix: does this control slow this threat down at all? */
	public boolean slows(Threat threat) {
		return threats.contains(threat);
	}

	/**
	 * The condition of the control on one CVE found in one component. A CVE without the CVSS data the condition
	 * needs (attack vector, privileges) does not count: the control lowers nothing that is not known.
	 */
	public abstract boolean countsOn(Cve cve, Component component);

	/** The matrix and the condition together: does this control slow this threat when it comes from this CVE? */
	public boolean slows(Threat threat, Cve cve, Component component) {
		return slows(threat) && countsOn(cve, component);
	}

	/** ISO/IEC 27001:2022 annex A number (8.8, 8.22, 8.5) or WAF. */
	public String getCode() {
		return code;
	}

	public String getLabel() {
		return label;
	}

	/** The threats of the matrix row, in catalogue order. */
	public Set<Threat> getThreats() {
		return EnumSet.copyOf(threats);
	}

	/** When the control counts, in words for the panel; null if it always counts. */
	public String getOnlyWhen() {
		return onlyWhen;
	}

}
