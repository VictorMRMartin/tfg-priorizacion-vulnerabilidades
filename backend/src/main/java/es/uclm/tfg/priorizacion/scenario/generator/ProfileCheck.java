package es.uclm.tfg.priorizacion.scenario.generator;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Whether a profile written in the page «Perfiles» (S2-4) is one the generator can use. Problems stop it from being
 * saved; warnings are allowed but probably a mistake, such as a server function that no service uses. The page shows
 * the same checks while the profile is written; this is the backend's guard.
 */
public final class ProfileCheck {

	/** A profile is named by its file: lowercase letters, digits and hyphens, so a code never leaves the folder. */
	public static final Pattern CODE = Pattern.compile("[a-z0-9][a-z0-9-]{0,39}");

	/** The most devices of one group: ten times the 300 workstations of the large profile. */
	public static final int MAX_COUNT = 3000;

	/** The MAGERIT valuation of a dimension: muy bajo, bajo, medio, alto, muy alto. */
	private static final Set<String> LEVELS = Set.of("MB", "B", "M", "A", "MA");

	private ProfileCheck() {
	}

	/** What stops a profile from being saved, and what is allowed but looks wrong. */
	public record Result(List<String> problems, List<String> warnings) {

		public boolean ok() {
			return problems.isEmpty();
		}
	}

	public static Result of(OrganizationProfile profile, FunctionCatalog catalog) {
		List<String> problems = new ArrayList<>();
		List<String> warnings = new ArrayList<>();
		Set<String> known = catalog.functions().stream().map(FunctionCatalog.Function::id).collect(Collectors.toSet());

		if (profile.code() == null || !CODE.matcher(profile.code()).matches() || profile.code().equals("perfiles")) {
			problems.add("The code must be up to 40 lowercase letters, digits and hyphens, and not 'perfiles'");
		}
		if (isBlank(profile.name())) {
			problems.add("The profile has no name");
		}
		if (profile.referenceDate() == null) {
			problems.add("The profile has no T");
		}
		if (profile.seed() == null || profile.seed() < 0) {
			problems.add("The seed must be a whole number of 0 or more");
		}

		List<OrganizationProfile.DeviceGroup> groups = profile.devices() == null ? List.of() : profile.devices();
		if (groups.isEmpty()) {
			problems.add("The profile has no devices");
		}
		Set<String> labels = new HashSet<>();
		Set<String> functionsOnDevices = new HashSet<>();
		Set<String> roles = new HashSet<>();
		for (OrganizationProfile.DeviceGroup group : groups) {
			String label = group.label();
			if (isBlank(label)) {
				problems.add("A group of devices has no name");
			} else if (!labels.add(label.trim())) {
				problems.add("Two groups of devices are called '" + label + "'");
			}
			if (group.count() < 1 || group.count() > MAX_COUNT) {
				problems.add("'" + label + "' must have between 1 and " + MAX_COUNT + " devices");
			}
			if (group.types() == null || group.types().isEmpty() || group.systems() == null || group.systems().isEmpty()) {
				problems.add("'" + label + "' has no equipment types or systems to draw from");
			}
			for (String function : group.functions()) {
				if (!known.contains(function)) {
					problems.add("'" + label + "' has the function '" + function + "', which the catalogue does not have");
				}
			}
			group.products().forEach((function, product) -> {
				if (!group.functions().contains(function)) {
					problems.add("'" + label + "' chooses a product for '" + function + "', a function it does not have");
				} else if (known.contains(function) && catalog.function(function).candidate(product).isEmpty()) {
					problems.add("'" + label + "' chooses '" + product + "', which is not a product of '" + function + "'");
				}
			});
			functionsOnDevices.addAll(group.functions());
			roles.add(group.role());
		}

		List<OrganizationProfile.ServiceSpec> services = profile.services() == null ? List.of() : profile.services();
		if (services.isEmpty()) {
			problems.add("The profile has no services");
		}
		Set<String> names = new HashSet<>();
		Set<String> functionsUsed = new HashSet<>();
		Set<String> rolesUsed = new HashSet<>();
		for (OrganizationProfile.ServiceSpec service : services) {
			String name = service.name();
			if (isBlank(name)) {
				problems.add("A service has no name");
			} else if (!names.add(name.trim())) {
				problems.add("Two services are called '" + name + "'");
			}
			if (!LEVELS.contains(service.c()) || !LEVELS.contains(service.i()) || !LEVELS.contains(service.d())) {
				problems.add("'" + name + "' needs its confidentiality, integrity and availability: MB, B, M, A or MA");
			}
			if (service.exposure() == null) {
				problems.add("'" + name + "' has no zone");
			}
			if (service.functions().isEmpty() && service.roles().isEmpty()) {
				problems.add("'" + name + "' uses no function and no device");
			}
			for (String function : service.functions()) {
				if (!functionsOnDevices.contains(function)) {
					problems.add("'" + name + "' uses '" + function + "', which no device of the profile has");
				}
			}
			for (String role : service.roles()) {
				if (!roles.contains(role)) {
					problems.add("'" + name + "' uses the devices of role '" + role + "', which the profile does not have");
				}
			}
			functionsUsed.addAll(service.functions());
			rolesUsed.addAll(service.roles());
		}

		for (OrganizationProfile.DeviceGroup group : groups) {
			List<String> unused = group.functions().stream().filter(f -> !functionsUsed.contains(f)).toList();
			boolean used = rolesUsed.contains(group.role()) || unused.size() < group.functions().size();
			if (!used) {
				warnings.add("No service uses '" + group.label() + "'");
			} else {
				unused.forEach(f -> warnings.add("'" + group.label() + "' has '" + f + "', which no service uses"));
			}
		}
		return new Result(problems, warnings);
	}

	private static boolean isBlank(String text) {
		return text == null || text.isBlank();
	}

}
