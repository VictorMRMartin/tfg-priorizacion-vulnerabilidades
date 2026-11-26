package es.uclm.tfg.priorizacion.scenario.generator;

import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/** Picks the CPE name of a release among the ones in the NVD CPE dictionary. */
public final class CpeNames {

	private static final Set<String> ANY = Set.of("*", "-");

	private CpeNames() {
	}

	/**
	 * The dictionary name for this version and update.
	 * <ul>
	 * <li>Only names with exactly this version.</li>
	 * <li>With an update (OpenSSH p2): the name with that update. Without one: update "-" or "*", which leaves
	 * out release candidates such as PHP 8.4.6:rc1.</li>
	 * <li>The other fields must be "-" or "*" (Nextcloud's community edition, not "enterprise"); "-" first.</li>
	 * </ul>
	 * @param names non-deprecated cpeName values from the NVD CPE API
	 */
	public static Optional<String> choose(List<String> names, String version, String update) {
		return names.stream()
				.filter(name -> {
					String[] f = split(name);
					if (f.length < 13 || !f[5].equals(version)) {
						return false;
					}
					boolean updateOk = update.isEmpty() ? ANY.contains(f[6]) : f[6].equalsIgnoreCase(update);
					for (int i = 7; i < 13; i++) {
						if (!ANY.contains(f[i])) {
							return false;
						}
					}
					return updateOk;
				})
				.min(Comparator.comparing((String name) -> !split(name)[6].equals("-")).thenComparing(name -> name));
	}

	/** The name to use when the dictionary does not have the version: the candidate's prefix + version + update. */
	public static String build(String prefix, String version, String update) {
		return prefix + ":" + version + ":" + (update.isEmpty() ? "*" : update) + ":*:*:*:*:*:*";
	}

	/** Splits a CPE name on ':' except escaped ones (\:). */
	private static String[] split(String name) {
		return name.split("(?<!\\\\):");
	}

}
