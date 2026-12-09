package es.uclm.tfg.priorizacion.web;

import java.math.BigDecimal;
import java.time.Instant;
import java.time.LocalDate;
import java.util.List;

import es.uclm.tfg.priorizacion.scenario.Component;
import es.uclm.tfg.priorizacion.scenario.ComponentType;
import es.uclm.tfg.priorizacion.vulnerability.AttackVector;
import es.uclm.tfg.priorizacion.vulnerability.CvssImpact;
import es.uclm.tfg.priorizacion.vulnerability.SsvcExploitation;
import es.uclm.tfg.priorizacion.vulnerability.SsvcTechnicalImpact;

/**
 * One CVE of a catalogue in detail (S1-18): each datum with its source and its date, and the chain from each device
 * to the component the CVE was found in (device -> firmware -> system -> program -> CVE).
 *
 * @param lastModified when NVD last changed the record
 * @param importedAt when this application read it from NVD
 * @param ssvc the SSVC decision points CISA gives; null if CISA has not scored it
 * @param epss the last EPSS loaded up to T; null if it has none
 * @param kev its entry in KEV; null if it is not there
 * @param chains one per component it was found in, in the order of their codes
 */
public record CveDetailView(
		String scenario,
		LocalDate referenceDate,
		String cve,
		String description,
		String vulnStatus,
		Instant published,
		Instant lastModified,
		Instant importedAt,
		Cvss cvss,
		Ssvc ssvc,
		Epss epss,
		Kev kev,
		List<Chain> chains) {

	/** The one CVSS score kept for the CVE (S1-5: 3.1 before 4.0) and who gave it; every field null without one. */
	public record Cvss(BigDecimal score, String version, String vector, String source, AttackVector attackVector,
			CvssImpact privilegesRequired, CvssImpact confidentiality, CvssImpact integrity, CvssImpact availability) {
	}

	public record Ssvc(SsvcExploitation exploitation, Boolean automatable, SsvcTechnicalImpact technicalImpact) {
	}

	/** An EPSS score of FIRST: the probability of exploitation in the next 30 days, from the file of that day. */
	public record Epss(BigDecimal score, BigDecimal percentile, LocalDate date, String modelVersion) {
	}

	/**
	 * Its entry in KEV.
	 *
	 * @param atT whether it was already there on day T
	 * @param source "CISA KEV" when the catalogue has it; "NVD" when only NVD's record says it (cisaExploitAdd), and
	 *        then the other fields are null
	 */
	public record Kev(LocalDate dateAdded, boolean atT, String source, String vendorProject, String product,
			String name, LocalDate dueDate, String knownRansomwareUse) {
	}

	/**
	 * A component the CVE was found in.
	 *
	 * @param found the code of that component
	 * @param layers from the device up to that component
	 * @param services the codes of the services the CVE reaches through it
	 */
	public record Chain(String found, List<Layer> layers, List<String> services) {
	}

	public record Layer(String code, String name, ComponentType type, String cpe, String version,
			String versionSource) {

		static Layer of(Component component) {
			return new Layer(component.getCode(), component.getName(), component.getType(), component.getCpe(),
					component.getVersion(), component.getVersionSource());
		}

	}

}
