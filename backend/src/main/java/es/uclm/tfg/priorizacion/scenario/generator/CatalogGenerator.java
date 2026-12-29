package es.uclm.tfg.priorizacion.scenario.generator;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Optional;
import java.util.Random;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import es.uclm.tfg.priorizacion.assetbase.AssetBaseFiles;
import es.uclm.tfg.priorizacion.assetbase.AssetBaseFiles.Equipment;
import es.uclm.tfg.priorizacion.assetbase.SoftwareProduct;
import es.uclm.tfg.priorizacion.config.AppProperties;
import es.uclm.tfg.priorizacion.scenario.MageritLevel;
import es.uclm.tfg.priorizacion.scenario.ScenarioFile;
import es.uclm.tfg.priorizacion.scenario.ScenarioFile.ComponentEntry;
import es.uclm.tfg.priorizacion.scenario.ScenarioFile.ServiceEntry;
import es.uclm.tfg.priorizacion.sources.nvd.NvdClient;
import tools.jackson.databind.json.JsonMapper;

/**
 * Turns an organization profile into a catalogue of devices with their layers (S1-17), written as a scenario
 * file of the sprint 1 format. For each group of devices of the profile, in order, and each device:
 * <ol>
 * <li>draw one of the group's makers, then one of its models in the S1-16 asset base among those of the group's
 * types that NVD knows with their firmware;</li>
 * <li>draw one of the group's systems;</li>
 * <li>firmware version by rule 1, system and endoflife.date programs by rules 2 and 3 ({@link VersionRules}), each
 * layer up to T minus its own patch delay;</li>
 * <li>the programs of the group's catalogue functions as the sprint 0 generator does: one candidate drawn, the
 * highest version of its Git tags up to the cut-off date, its CPE name from the NVD dictionary; a product with no
 * official Git repository takes its version from that dictionary too, by rule 1 (S2-5);</li>
 * <li>every layer runs on the one below: program, system, firmware, device.</li>
 * </ol>
 * Then each service of the profile, with its MAGERIT valuation, uses the components of its functions and roles.
 * The same profile, asset base, version files and seed always give the same catalogue.
 */
@Component
public class CatalogGenerator {

	private static final Logger log = LoggerFactory.getLogger(CatalogGenerator.class);

	/** A profile is named by its file: letters, digits and hyphens, so a code never leaves scenarios/perfiles/. */
	private static final Pattern PROFILE_CODE = Pattern.compile("[a-z0-9-]+");

	private final AppProperties properties;

	private final JsonMapper jsonMapper;

	private final GitReleases gitReleases;

	private final NvdClient nvdClient;

	public CatalogGenerator(AppProperties properties, JsonMapper jsonMapper, GitReleases gitReleases,
			NvdClient nvdClient) {
		this.properties = properties;
		this.jsonMapper = jsonMapper;
		this.gitReleases = gitReleases;
		this.nvdClient = nvdClient;
	}

	/** What the generator reads: the asset base, the saved firmware versions, Git tags and the NVD dictionary. */
	interface Sources {

		List<Equipment> equipment();

		Optional<SoftwareProduct> software(String product);

		List<CpeEntry> firmware(String firmwareCpe);

		List<ReleasedVersion> releases(FunctionCatalog.Candidate candidate);

		List<String> cpeNames(String matchString);

		/** Every name of this product in the NVD CPE dictionary, e.g. of cpe:2.3:o:microsoft:windows_11_25h2. */
		List<CpeEntry> dictionary(String product);
	}

	/** The profiles of scenarios/perfiles/, from the smallest to the largest organization. */
	public List<OrganizationProfile> profiles() {
		Path folder = properties.scenariosPath().resolve("perfiles");
		try (Stream<Path> files = Files.list(folder)) {
			return files.filter(file -> file.getFileName().toString().endsWith(".json"))
					.map(file -> jsonMapper.readValue(file.toFile(), OrganizationProfile.class))
					.sorted(Comparator.comparingInt(CatalogGenerator::devices))
					.toList();
		} catch (IOException e) {
			throw new UncheckedIOException("Could not list the profiles in " + folder, e);
		}
	}

	/** scenarios/catalogo-funciones.json: the functions a profile can give its servers and its services. */
	public FunctionCatalog functionCatalog() {
		return jsonMapper.readValue(properties.scenariosPath().resolve("catalogo-funciones.json").toFile(),
				FunctionCatalog.class);
	}

	/** How many devices an organization of this profile has. */
	public static int devices(OrganizationProfile profile) {
		return profile.devices().stream().mapToInt(OrganizationProfile.DeviceGroup::count).sum();
	}

	/**
	 * The catalogue of a profile of scenarios/perfiles/, generated in memory and not written (S2-1, the preview of
	 * the web page). NVD's answers are saved by day, so generating it again the same day asks NVD nothing.
	 * @param profileCode e.g. pequena
	 * @throws NoSuchElementException if there is no such profile
	 */
	public ScenarioFile catalogue(String profileCode, Long seed, LocalDate referenceDate) {
		return catalogue(profilePath(profileCode), seed, referenceDate);
	}

	/** Writes the catalogue as scenarios/&lt;code&gt;/escenario.json, as the generate command does, and says where. */
	public Path write(ScenarioFile catalogue) {
		Path output = properties.scenariosPath().resolve(catalogue.code()).resolve("escenario.json");
		write(catalogue, output);
		return output;
	}

	/** True if scenarios/perfiles/ has a profile with this code. */
	public boolean hasProfile(String profileCode) {
		return PROFILE_CODE.matcher(profileCode).matches()
				&& Files.isRegularFile(properties.scenariosPath().resolve("perfiles").resolve(profileCode + ".json"));
	}

	private Path profilePath(String profileCode) {
		if (!hasProfile(profileCode)) {
			throw new NoSuchElementException("There is no profile '" + profileCode + "' in scenarios/perfiles/");
		}
		return properties.scenariosPath().resolve("perfiles").resolve(profileCode + ".json");
	}

	/**
	 * @param profilePath   the profile, e.g. ../scenarios/perfiles/pequena.json
	 * @param output        where to write escenario.json
	 * @param seed          seed for the draws; null = the profile's. Another seed adds it to the code (pequena-s7).
	 * @param referenceDate T; null = the profile's. Another T adds its year to the code (pequena-2025).
	 */
	public ScenarioFile generate(Path profilePath, Path output, Long seed, LocalDate referenceDate) {
		ScenarioFile catalogue = catalogue(profilePath, seed, referenceDate);
		write(catalogue, output);
		return catalogue;
	}

	private ScenarioFile catalogue(Path profilePath, Long seed, LocalDate referenceDate) {
		return catalogue(jsonMapper.readValue(profilePath.toFile(), OrganizationProfile.class), seed, referenceDate);
	}

	/**
	 * The catalogue of a profile that may not be saved yet (S2-4 checks that it can be generated before saving it).
	 * @throws IllegalStateException    if it cannot be generated on its T, e.g. a system with no supported branch then
	 * @throws IllegalArgumentException if it names a function the catalogue does not have
	 */
	public ScenarioFile catalogue(OrganizationProfile profile, Long seed, LocalDate referenceDate) {
		FunctionCatalog catalog = functionCatalog();
		Path base = properties.dataPath().resolve("asset-base").resolve(profile.assetBase());
		List<Equipment> equipment = AssetBaseFiles.readEquipment(base.resolve("equipment.csv"));
		Map<String, SoftwareProduct> software = AssetBaseFiles.readSoftware(base.resolve("software.csv"));
		FirmwareVersions firmware = new FirmwareVersions(
				properties.dataPath().resolve("raw").resolve("nvd-cpe").resolve(profile.assetBase()), jsonMapper);

		Sources sources = new Sources() {
			public List<Equipment> equipment() {
				return equipment;
			}

			public Optional<SoftwareProduct> software(String product) {
				return Optional.ofNullable(software.get(product));
			}

			public List<CpeEntry> firmware(String firmwareCpe) {
				return firmware.of(firmwareCpe);
			}

			public List<ReleasedVersion> releases(FunctionCatalog.Candidate candidate) {
				return gitReleases.releases(candidate);
			}

			public List<String> cpeNames(String matchString) {
				return nvdClient.findCpeNames(matchString);
			}

			public List<CpeEntry> dictionary(String product) {
				return FirmwareVersions.parse(jsonMapper.readTree(nvdClient.findCpeAnswer(product)));
			}
		};
		return build(profile, catalog, sources, seed, referenceDate);
	}

	/** The catalogue of this profile, checked as a scenario file; reads only what the sources give. */
	static ScenarioFile build(OrganizationProfile profile, FunctionCatalog catalog, Sources sources, Long seed,
			LocalDate referenceDate) {
		long usedSeed = seed != null ? seed : profile.seed();
		LocalDate t = referenceDate != null ? referenceDate : profile.referenceDate();
		log.info("Generating catalogue '{}' with seed {}, T = {}, patch delay {} months unless a group says otherwise",
				profile.code(), usedSeed, t, profile.patchDelayMonths());

		Builder builder = new Builder(catalog, sources, t, profile.patchDelayMonths(), new Random(usedSeed));
		for (OrganizationProfile.DeviceGroup group : profile.devices()) {
			builder.devices(group);
		}
		List<ServiceEntry> services = new ArrayList<>();
		for (OrganizationProfile.ServiceSpec spec : profile.services()) {
			services.add(builder.service("S%02d".formatted(services.size() + 1), spec));
		}

		// Another T or seed gives another code, so it does not replace the profile's catalogue (S2-1)
		boolean otherT = !t.equals(profile.referenceDate());
		boolean otherSeed = profile.seed() == null || usedSeed != profile.seed();
		String code = profile.code() + (otherT ? "-" + t.getYear() : "") + (otherSeed ? "-s" + usedSeed : "");
		List<String> differences = new ArrayList<>();
		if (otherT) {
			differences.add("T = " + ScenarioGenerator.SPANISH_DATE.format(t));
		}
		if (otherSeed) {
			differences.add("semilla " + usedSeed);
		}
		String name = differences.isEmpty() ? profile.name()
				: profile.name() + " (" + String.join(", ", differences) + ")";
		return new ScenarioFile(code, name, profile.sector(), t, usedSeed, services, builder.components, List.of())
				.normalized();
	}

	/** Adds the devices of a profile one by one, drawing in a fixed order so the seed decides everything. */
	private static final class Builder {

		private final FunctionCatalog catalog;

		private final Sources sources;

		private final LocalDate t;

		private final int defaultDelay;

		private final Random random;

		private final List<ComponentEntry> components = new ArrayList<>();

		/** The programs of each catalogue function, and the top components of the devices of each role. */
		private final Map<String, List<String>> byFunction = new LinkedHashMap<>();

		private final Map<String, List<String>> byRole = new LinkedHashMap<>();

		private Builder(FunctionCatalog catalog, Sources sources, LocalDate t, int defaultDelay, Random random) {
			this.catalog = catalog;
			this.sources = sources;
			this.t = t;
			this.defaultDelay = defaultDelay;
			this.random = random;
		}

		private void devices(OrganizationProfile.DeviceGroup group) {
			Map<String, List<Equipment>> byVendor = models(group);
			List<String> vendors = List.copyOf(byVendor.keySet());
			OrganizationProfile.LayerDelays delays = group.patchDelayMonths();
			LocalDate firmwareCutoff = cutoff(delays == null ? null : delays.firmware());
			LocalDate systemCutoff = cutoff(delays == null ? null : delays.system());
			LocalDate programsCutoff = cutoff(delays == null ? null : delays.programs());
			log.info("{} x{}: makers {}; versions up to {} (firmware), {} (system), {} (programs)", group.label(),
					group.count(), vendors, firmwareCutoff, systemCutoff, programsCutoff);

			for (int k = 1; k <= group.count(); k++) {
				String device = group.count() == 1 ? group.label() : "%s %02d".formatted(group.label(), k);
				List<Equipment> models = byVendor.get(vendors.get(random.nextInt(vendors.size())));
				Equipment model = models.get(random.nextInt(models.size()));
				OrganizationProfile.SoftwareChoice system = group.systems().get(random.nextInt(group.systems().size()));

				String hardware = add(device + " · " + model.vendor() + " " + model.model(),
						model.hardwareCpe() + ":-:*:*:*:*:*:*:*", "-", "base de activos: " + model.source(), null, false);
				String firmware = firmware(device, model, hardware, firmwareCutoff);
				String os = software(device, system, firmware, systemCutoff);

				List<String> top = new ArrayList<>();
				for (String function : group.functions()) {
					String program = function(device, catalog.function(function), group.products().get(function), os,
							programsCutoff);
					byFunction.computeIfAbsent(function, f -> new ArrayList<>()).add(program);
					top.add(program);
				}
				for (OrganizationProfile.SoftwareChoice program : group.programs()) {
					top.add(software(device, program, os, programsCutoff));
				}
				byRole.computeIfAbsent(group.role(), r -> new ArrayList<>()).addAll(top.isEmpty() ? List.of(os) : top);
			}
		}

		/**
		 * The models of the group's types that NVD knows with their firmware, by maker: the group's makers in its
		 * order, or every maker in the order of the asset base. A maker is drawn first, then one of its models, so a
		 * maker with thousands of models (Lenovo) is not drawn more often than the others. The models the group
		 * excludes (excludeModels) are left out.
		 */
		private Map<String, List<Equipment>> models(OrganizationProfile.DeviceGroup group) {
			Map<String, List<Equipment>> byVendor = new LinkedHashMap<>();
			if (group.vendors() != null) {
				group.vendors().forEach(vendor -> byVendor.put(vendor, new ArrayList<>()));
			}
			Pattern excluded = group.excludeModels() == null ? null : Pattern.compile(group.excludeModels());
			for (Equipment e : sources.equipment()) {
				if (group.types().contains(e.type()) && e.hasFirmware()
						&& (group.vendors() == null || group.vendors().contains(e.vendor()))
						&& (excluded == null || !excluded.matcher(e.model()).find())) {
					byVendor.computeIfAbsent(e.vendor(), v -> new ArrayList<>()).add(e);
				}
			}
			byVendor.values().removeIf(List::isEmpty);
			if (byVendor.isEmpty()) {
				throw new IllegalStateException("The asset base has no model of " + group.types() + " by "
						+ group.vendors() + " with its firmware in NVD");
			}
			return byVendor;
		}

		private LocalDate cutoff(Integer months) {
			return t.minusMonths(months != null ? months : defaultDelay);
		}

		/** Rule 1; without any version known on the cut-off date, the dictionary's name with no version ("-"). */
		private String firmware(String device, Equipment model, String runsOn, LocalDate cutoff) {
			String name = device + " · firmware de " + model.model();
			Optional<CpeEntry> known = VersionRules.highestKnownAt(sources.firmware(model.firmwareCpe()), cutoff);
			if (known.isEmpty()) {
				log.warn("{}: NVD knew no version of {} on {}", device, model.firmwareCpe(), cutoff);
				return add(name, model.firmwareCpe() + ":-:*:*:*:*:*:*:*", "-",
						"diccionario CPE de NVD: ninguna versión conocida el " + cutoff, runsOn, false);
			}
			CpeEntry entry = known.get();
			return add(name, entry.cpeName(), entry.version(), knownInNvd(entry, cutoff), runsOn, false);
		}

		/** The versionSource of a version taken by rule 1. */
		private static String knownInNvd(CpeEntry entry, LocalDate cutoff) {
			return "diccionario CPE de NVD: la versión más alta conocida el " + cutoff + " (alta en NVD el "
					+ entry.created() + "); aproximada";
		}

		/**
		 * Rules 2 and 3: a system or program of endoflife.date, its CPE from the profile's template. With {nvdVersion}
		 * (Windows), the version is the highest one of the product NVD knew on the cut-off date, by rule 1.
		 */
		private String software(String device, OrganizationProfile.SoftwareChoice choice, String runsOn,
				LocalDate cutoff) {
			SoftwareProduct product = sources.software(choice.product()).orElseThrow(() -> new IllegalStateException(
					"The asset base has no product '" + choice.product() + "' of endoflife.date"));
			Pattern branches = choice.branches() == null ? null : Pattern.compile(choice.branches());
			VersionRules.BranchVersion version = VersionRules.branchAt(product.releases(), branches, cutoff)
					.orElseThrow(() -> new IllegalStateException("'" + choice.product()
							+ "' has no supported branch on " + cutoff + " matching " + choice.branches()));
			String template = choice.cpe() != null ? choice.cpe() : product.cpe() + ":{version}:*:*:*:*:*:*:*";
			String source = "endoflife.date: rama " + version.branch() + " (" + version.branchDate() + ")";
			String cpe;
			if (template.contains("{nvdVersion}")) {
				String nvdProduct = VersionRules.product(template, version);
				Optional<CpeEntry> known = VersionRules.highestKnownAt(sources.dictionary(nvdProduct), cutoff);
				cpe = VersionRules.fill(template, version, known.map(CpeEntry::version).orElse(version.build()));
				source += known.map(entry -> "; diccionario CPE de NVD: la versión más alta de " + nvdProduct
						+ " conocida el " + cutoff + " (alta en NVD el " + entry.created() + "); aproximada")
						.orElse("; NVD no conocía ninguna versión de " + nvdProduct + " el " + cutoff
								+ ": la versión base de la rama");
			} else {
				cpe = VersionRules.fill(template, version);
				source += version.exact() ? ", última corrección " + version.version() + " (" + version.versionDate() + ")"
						: "; su última corrección salió después del " + cutoff + ", aproximada";
			}
			return add(device + " · " + product.label() + " " + version.branch(), cpe, cpe.split(":")[5], source,
					runsOn, false);
		}

		/**
		 * A catalogue function as the sprint 0 generator does it. A candidate with no official Git repository takes the
		 * highest plain release NVD knew on the cut-off date (rule 1), so no version is written by hand (S2-5).
		 * @param chosen the product the profile chooses (S3-1); null = the one drawn. One is drawn in any case, so
		 *               choosing a product does not change what the seed gives everything else
		 */
		private String function(String device, FunctionCatalog.Function function, String chosen, String runsOn,
				LocalDate cutoff) {
			FunctionCatalog.Candidate drawn = ScenarioGenerator.pick(function.candidates(), random);
			FunctionCatalog.Candidate candidate = chosen == null ? drawn
					: function.candidate(chosen).orElseThrow(() -> new IllegalArgumentException(
							"'" + chosen + "' is not a product of the function '" + function.id() + "'"));
			String product = candidate.cpe().split(":")[4].replace('_', ' ');
			if (!candidate.hasRepo()) {
				List<CpeEntry> releases = sources.dictionary(candidate.cpe()).stream()
						.filter(entry -> CpeNames.isPlainRelease(entry.cpeName()))
						.toList();
				CpeEntry known = VersionRules.highestKnownAt(releases, cutoff).orElseThrow(() -> new IllegalStateException(
						"NVD knew no version of " + candidate.key() + " on " + cutoff));
				return add(device + " · " + product + " " + known.version() + " (" + function.name() + ")",
						known.cpeName(), known.version(), knownInNvd(known, cutoff), runsOn, candidate.isWebApplication());
			}
			ReleasedVersion release = ReleasedVersion.highestUpTo(sources.releases(candidate), cutoff)
					.orElseThrow(() -> new IllegalStateException(
							candidate.key() + " has no release on or before " + cutoff));
			Optional<String> inDictionary = CpeNames.choose(
					sources.cpeNames(candidate.cpe() + ":" + release.version()), release.version(), release.update());
			String cpe = inDictionary.orElseGet(() -> CpeNames.build(candidate.cpe(), release.version(), release.update()));
			String source = release.source() + " tag " + release.tag() + " (" + release.date() + ")"
					+ (inDictionary.isPresent() ? "" : "; no está en el diccionario CPE de NVD");
			return add(device + " · " + product + " " + release.label() + " (" + function.name() + ")", cpe,
					release.label(), source, runsOn, candidate.isWebApplication());
		}

		private String add(String name, String cpe, String version, String source, String runsOn, boolean web) {
			String code = "C%04d".formatted(components.size() + 1);
			components.add(new ComponentEntry(code, name, cpe, version, source, runsOn, web ? Boolean.TRUE : null));
			return code;
		}

		private ServiceEntry service(String code, OrganizationProfile.ServiceSpec spec) {
			LinkedHashSet<String> used = new LinkedHashSet<>();
			spec.functions().forEach(function -> used.addAll(byFunction.getOrDefault(function, List.of())));
			spec.roles().forEach(role -> used.addAll(byRole.getOrDefault(role, List.of())));
			if (used.isEmpty()) {
				throw new IllegalStateException("Service '" + spec.name() + "' uses no device of the profile");
			}
			return new ServiceEntry(code, spec.name(), MageritLevel.fromCode(spec.c()), MageritLevel.fromCode(spec.i()),
					MageritLevel.fromCode(spec.d()), spec.exposure(), List.copyOf(used), spec.controls());
		}
	}

	private void write(ScenarioFile catalogue, Path output) {
		try {
			if (output.getParent() != null) {
				Files.createDirectories(output.getParent());
			}
			Files.writeString(output, jsonMapper.writerWithDefaultPrettyPrinter().writeValueAsString(catalogue));
			log.info("Wrote {} components and {} services to {}", catalogue.components().size(),
					catalogue.services().size(), output.toAbsolutePath().normalize());
		} catch (IOException e) {
			throw new UncheckedIOException("Could not write " + output, e);
		}
	}

}
