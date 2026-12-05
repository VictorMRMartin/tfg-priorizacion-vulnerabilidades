package es.uclm.tfg.priorizacion.scenario.generator;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Random;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import es.uclm.tfg.priorizacion.config.AppProperties;
import es.uclm.tfg.priorizacion.scenario.Criticality;
import es.uclm.tfg.priorizacion.scenario.MageritLevel;
import es.uclm.tfg.priorizacion.scenario.ScenarioFile;
import es.uclm.tfg.priorizacion.sources.nvd.NvdClient;
import tools.jackson.databind.json.JsonMapper;

/**
 * Turns a hand-written sector template into a scenario file (S0-3):
 * <ol>
 * <li>for each function of the template, in order, draw one of its candidate products from the catalogue
 * with the seed (the only random step);</li>
 * <li>release dates from the tags of the product's Git repository, cached in scenarios/versions/;</li>
 * <li>keep the highest version released on or before T minus the template's patch delay;</li>
 * <li>its CPE name from the NVD CPE dictionary (built by hand when the dictionary lacks the version);</li>
 * <li>criticality from the MAGERIT C/I/D valuation (the highest of the three);</li>
 * <li>write escenario.json.</li>
 * </ol>
 * The same catalogue, template, version files and seed always give the same scenario.
 */
@Component
public class ScenarioGenerator {

	private static final Logger log = LoggerFactory.getLogger(ScenarioGenerator.class);

	private static final DateTimeFormatter SPANISH_DATE =
			DateTimeFormatter.ofPattern("d 'de' MMMM 'de' yyyy", Locale.forLanguageTag("es"));

	private final AppProperties properties;
	private final JsonMapper jsonMapper;
	private final GitReleases gitReleases;
	private final NvdClient nvdClient;

	public ScenarioGenerator(AppProperties properties, JsonMapper jsonMapper, GitReleases gitReleases,
			NvdClient nvdClient) {
		this.properties = properties;
		this.jsonMapper = jsonMapper;
		this.gitReleases = gitReleases;
		this.nvdClient = nvdClient;
	}

	/**
	 * @param templatePath  the sector template, e.g. ../scenarios/sectores/pyme.json
	 * @param output        where to write escenario.json
	 * @param seed          seed for the product draw; null = the template's
	 * @param referenceDate T; null = the template's. Another T adds its year to the scenario code (pyme-2025).
	 */
	public ScenarioFile generate(Path templatePath, Path output, Long seed, LocalDate referenceDate) {
		SectorTemplate template = jsonMapper.readValue(templatePath.toFile(), SectorTemplate.class);
		FunctionCatalog catalog = jsonMapper.readValue(
				properties.scenariosPath().resolve("catalogo-funciones.json").toFile(), FunctionCatalog.class);

		long usedSeed = seed != null ? seed : template.seed();
		LocalDate t = referenceDate != null ? referenceDate : template.referenceDate();
		LocalDate cutoff = t.minusMonths(template.patchDelayMonths());
		log.info("Generating '{}' with seed {}, T = {}, versions up to {}", template.code(), usedSeed, t, cutoff);

		Random random = new Random(usedSeed);
		List<ScenarioFile.AssetEntry> assets = new ArrayList<>();
		for (SectorTemplate.TemplateFunction tf : template.functions()) {
			FunctionCatalog.Function function = catalog.function(tf.function());
			FunctionCatalog.Candidate candidate = pick(function.candidates(), random);
			assets.add(asset(assets.size() + 1, tf, function, candidate, cutoff));
		}

		boolean otherT = !t.equals(template.referenceDate());
		String code = otherT ? template.code() + "-" + t.getYear() : template.code();
		String name = otherT ? template.name() + " (T = " + SPANISH_DATE.format(t) + ")" : template.name();
		ScenarioFile scenario = new ScenarioFile(code, name, template.sector(), t, usedSeed, List.of(), List.of(),
				assets);
		write(scenario, output);
		return scenario;
	}

	/** The random step: one candidate per function, drawn in the template's order. */
	static FunctionCatalog.Candidate pick(List<FunctionCatalog.Candidate> candidates, Random random) {
		return candidates.get(random.nextInt(candidates.size()));
	}

	private ScenarioFile.AssetEntry asset(int number, SectorTemplate.TemplateFunction tf,
			FunctionCatalog.Function function, FunctionCatalog.Candidate candidate, LocalDate cutoff) {
		ReleasedVersion release = ReleasedVersion.highestUpTo(gitReleases.releases(candidate), cutoff)
				.orElseThrow(() -> new IllegalStateException(
						candidate.key() + " has no release on or before " + cutoff));

		Optional<String> inDictionary = CpeNames.choose(
				nvdClient.findCpeNames(candidate.cpe() + ":" + release.version()), release.version(), release.update());
		String cpe = inDictionary.orElseGet(() -> CpeNames.build(candidate.cpe(), release.version(), release.update()));
		String versionSource = release.source() + " tag " + release.tag() + " (" + release.date() + ")"
				+ (inDictionary.isPresent() ? "" : "; no está en el diccionario CPE de NVD");

		MageritLevel c = MageritLevel.fromCode(tf.c());
		MageritLevel i = MageritLevel.fromCode(tf.i());
		MageritLevel d = MageritLevel.fromCode(tf.d());
		String code = String.format("A%02d", number);
		log.info("{} {}: {} {} ({})", code, function.id(), candidate.key(), release.label(), release.date());
		return new ScenarioFile.AssetEntry(code, function.id(), function.assetType(), cpe, release.label(),
				versionSource, tf.exposure(), c, i, d, Criticality.of(c, i, d));
	}

	private void write(ScenarioFile scenario, Path output) {
		try {
			if (output.getParent() != null) {
				Files.createDirectories(output.getParent());
			}
			Files.writeString(output, jsonMapper.writerWithDefaultPrettyPrinter().writeValueAsString(scenario));
			log.info("Wrote {} assets to {}", scenario.assets().size(), output.toAbsolutePath().normalize());
		} catch (java.io.IOException e) {
			throw new java.io.UncheckedIOException("Could not write " + output, e);
		}
	}

}
