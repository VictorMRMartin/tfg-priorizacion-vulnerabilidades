package es.uclm.tfg.priorizacion.scenario.generator;

import java.time.LocalDate;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * One release of a product, read from a Git tag.
 * @param version e.g. 10.0 (OpenSSH) or 2.4.63
 * @param update  e.g. p2 (OpenSSH), empty when the product has none
 * @param date    date of the tag
 * @param tag     the tag as written in the repository, e.g. V_10_0_P2
 * @param source  where it comes from, e.g. git:https://github.com/openssh/openssh-portable
 */
public record ReleasedVersion(String version, String update, LocalDate date, String tag, String source) {

	/** Orders versions by their numbers (2.4.9 before 2.4.63), then by update (p1 before p2). */
	public static final Comparator<ReleasedVersion> ORDER = Comparator
			.comparing(ReleasedVersion::version, ReleasedVersion::compareNatural)
			.thenComparing(ReleasedVersion::update, ReleasedVersion::compareNatural);

	/** Version and update together, as the scenario shows it: 10.0p2. */
	public String label() {
		return version + update;
	}

	/**
	 * The release a tag stands for, or empty when the tag is not a stable release of the candidate
	 * (release candidates, branches of other products in the same repository...).
	 */
	public static Optional<ReleasedVersion> fromTag(String tag, LocalDate date, Pattern tagPattern, String source) {
		Matcher m = tagPattern.matcher(tag);
		if (!m.matches()) {
			return Optional.empty();
		}
		String version = m.group("v").replace('_', '.');
		String update = tagPattern.pattern().contains("(?<u>") && m.group("u") != null ? m.group("u").toLowerCase() : "";
		return Optional.of(new ReleasedVersion(version, update, date, tag, source));
	}

	/**
	 * The version rule: the highest version released on or before the cut-off date (T minus the patch delay).
	 */
	public static Optional<ReleasedVersion> highestUpTo(List<ReleasedVersion> releases, LocalDate cutoff) {
		return releases.stream()
				.filter(r -> !r.date().isAfter(cutoff))
				.max(ORDER);
	}

	/** Compares text by its runs of digits as numbers and the rest as text: "2.4.9" < "2.4.63", "" < "p1". */
	static int compareNatural(String a, String b) {
		Matcher ma = CHUNK.matcher(a);
		Matcher mb = CHUNK.matcher(b);
		while (true) {
			boolean hasA = ma.find();
			boolean hasB = mb.find();
			if (!hasA || !hasB) {
				return Boolean.compare(hasA, hasB);
			}
			String ca = ma.group();
			String cb = mb.group();
			boolean numA = Character.isDigit(ca.charAt(0));
			boolean numB = Character.isDigit(cb.charAt(0));
			int c;
			if (numA && numB) {
				c = new java.math.BigInteger(ca).compareTo(new java.math.BigInteger(cb));
			} else if (numA != numB) {
				c = numA ? 1 : -1; // 1.0.1 after 1.0.rc
			} else {
				c = ca.compareToIgnoreCase(cb);
			}
			if (c != 0) {
				return c;
			}
		}
	}

	private static final Pattern CHUNK = Pattern.compile("\\d+|[^\\d.]+");

}
