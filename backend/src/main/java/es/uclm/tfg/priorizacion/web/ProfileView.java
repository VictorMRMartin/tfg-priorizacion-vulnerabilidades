package es.uclm.tfg.priorizacion.web;

import java.time.LocalDate;
import java.util.List;
import java.util.regex.Pattern;

import es.uclm.tfg.priorizacion.scenario.generator.CatalogGenerator;
import es.uclm.tfg.priorizacion.scenario.generator.OrganizationProfile;

/**
 * An organization profile of scenarios/perfiles/, as the page «Generar catálogo» offers it (S2-1): its default T
 * and seed and its groups of devices.
 * @param summary  the first sentence of its description, without its story id, e.g. "Perfil de una empresa pequeña
 *                 (...): 2 servidores y 20 puestos, sin suponer su negocio"
 * @param basedOn  the profile it was copied from in the page «Perfiles» (S2-4); null = written by hand
 * @param services how many services it has
 */
public record ProfileView(String code, String name, String summary, LocalDate referenceDate, Long seed, int devices,
		List<Group> groups, String basedOn, int services) {

	/** A group of alike devices: "Puesto", 20. */
	public record Group(String label, String role, int count) {
	}

	/** A story id at the end of a sentence, " (S1-17)": for the developer, not for the page. */
	private static final Pattern STORY = Pattern.compile("\\s*\\(S\\d+-\\d+\\)$");

	static ProfileView of(OrganizationProfile profile) {
		String description = profile.description() == null ? "" : profile.description();
		int end = description.indexOf(". ");
		String summary = STORY.matcher(end < 0 ? description : description.substring(0, end)).replaceFirst("")
				.replaceFirst("\\.$", "");
		return new ProfileView(profile.code(), profile.name(), summary, profile.referenceDate(), profile.seed(),
				CatalogGenerator.devices(profile),
				profile.devices().stream().map(g -> new Group(g.label(), g.role(), g.count())).toList(), profile.basedOn(),
				profile.services().size());
	}

}
