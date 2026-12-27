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
					return updateOk && isAnyFrom(f, 7);
				})
				.min(Comparator.comparing((String name) -> !split(name)[6].equals("-")).thenComparing(name -> name));
	}

	/**
	 * Whether a name is a plain release: a version with no update, edition or platform. Leaves out release candidates
	 * (ProFTPD 1.3.10:rc5) and special editions (S2-5).
	 */
	public static boolean isPlainRelease(String name) {
		String[] f = split(name);
		return f.length >= 13 && !ANY.contains(f[5]) && isAnyFrom(f, 6);
	}

	/** Whether every field of a split name, from this one on, is "*" or "-". */
	private static boolean isAnyFrom(String[] fields, int first) {
		for (int i = first; i < 13; i++) {
			if (!ANY.contains(fields[i])) {
				return false;
			}
		}
		return true;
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
