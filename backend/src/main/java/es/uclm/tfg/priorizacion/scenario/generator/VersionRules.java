package es.uclm.tfg.priorizacion.scenario.generator;

import java.time.LocalDate;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

import es.uclm.tfg.priorizacion.assetbase.SoftwareRelease;

/**
 * The version of each layer of a generated device on the cut-off date (T minus the patch delay), S1-17. No public
 * source gives the dated history of every firmware or every patch, so each rule uses the closest data there is, and
 * the generator marks the approximate results in the component's versionSource.
 */
public final class VersionRules {

	private static final Set<String> NO_VERSION = Set.of("*", "-");

	/** The edition at the end of a Windows branch: 11-24h2-w (workstation), 11-24h2-e-lts, 10-21h2-iot-lts... */
	private static final Pattern EDITION = Pattern.compile("-(w|e|iot)(-lts)?$|-lts$");

	private VersionRules() {
	}

	/**
	 * Rule 1, firmware (and the build of Windows, rule 3): the highest version that the NVD CPE dictionary already
	 * listed on the cut-off date. The date NVD added a version is not the date the maker released it (it is usually
	 * later), so the result is approximate. Deprecated names and the names without a version ("-") are left out.
	 * @return empty if NVD knew no version of this product on that date
	 */
	public static Optional<CpeEntry> highestKnownAt(List<CpeEntry> entries, LocalDate cutoff) {
		return entries.stream()
				.filter(entry -> !entry.deprecated() && !entry.created().isAfter(cutoff)
						&& !NO_VERSION.contains(entry.version()))
				.max(Comparator.comparing(CpeEntry::version, ReleasedVersion::compareNatural)
						.thenComparing(CpeEntry::cpeName));
	}

	/**
	 * A branch of endoflife.date and its version on the cut-off date.
	 * @param branch      e.g. 24.04, 138 or 11-24h2-w
	 * @param version     its latest patch if it came out on or before the cut-off date (exact), or else the branch
	 *                    itself (approximate: endoflife.date only gives today's latest patch)
	 * @param branchDate  when the branch came out
	 * @param versionDate when that latest patch came out; null when the version is the branch
	 * @param build       its latest version whatever its date (for Windows, the build number of the branch); the
	 *                    branch if endoflife.date has none
	 */
	public record BranchVersion(String branch, String version, LocalDate branchDate, LocalDate versionDate,
			String build) {

		public boolean exact() {
			return versionDate != null;
		}
	}

	/**
	 * Rule 2, systems and programs of endoflife.date: the newest branch out and still supported on the cut-off date
	 * (among those matching the profile's pattern); its latest patch if it was already out, or else the branch.
	 * @param branches pattern the branch name must match; null = any
	 * @return empty if no branch fits
	 */
	public static Optional<BranchVersion> branchAt(List<SoftwareRelease> releases, Pattern branches, LocalDate cutoff) {
		return releases.stream()
				.filter(r -> r.releaseDate() != null && !r.releaseDate().isAfter(cutoff))
				.filter(r -> r.eolFrom() == null || r.eolFrom().isAfter(cutoff))
				.filter(r -> branches == null || branches.matcher(r.name()).matches())
				.max(Comparator.comparing(SoftwareRelease::releaseDate)
						.thenComparing(SoftwareRelease::name, ReleasedVersion::compareNatural))
				.map(r -> {
					boolean patched = r.latest() != null && r.latestDate() != null && !r.latestDate().isAfter(cutoff);
					return new BranchVersion(r.name(), patched ? r.latest() : r.name(), r.releaseDate(),
							patched ? r.latestDate() : null, r.latest() != null ? r.latest() : r.name());
				});
	}

	/**
	 * Rule 3, Windows: NVD names a Windows feature update as its own product, so the branch 11-24h2-w of
	 * endoflife.date is the product windows_11_24h2 (this method gives the "11_24h2"). Its version is the highest
	 * build of that product NVD knew on the cut-off date, by rule 1 ({nvdVersion}: the monthly updates up to then are
	 * installed), or the base build {@link BranchVersion#build()} if NVD knew none.
	 */
	public static String branchId(String branch) {
		return EDITION.matcher(branch).replaceFirst("").replace('-', '_');
	}

	/** The profile's CPE template with the values of this branch: {branch}, {branchId}, {version} and {build}. */
	public static String fill(String template, BranchVersion version) {
		return template.replace("{branchId}", branchId(version.branch()))
				.replace("{branch}", version.branch())
				.replace("{version}", version.version())
				.replace("{build}", version.build());
	}

	/** The template with the values of this branch and, in place of {nvdVersion}, this version. */
	public static String fill(String template, BranchVersion version, String nvdVersion) {
		return fill(template.replace("{nvdVersion}", nvdVersion), version);
	}

	/** The product a template names, without its version: cpe:2.3:o:microsoft:windows_11_25h2. */
	public static String product(String template, BranchVersion version) {
		return String.join(":", Arrays.copyOf(fill(template, version).split(":"), 5));
	}

}
