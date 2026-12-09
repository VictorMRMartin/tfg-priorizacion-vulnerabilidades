package es.uclm.tfg.priorizacion.cli;

import java.nio.file.Path;
import java.time.LocalDate;
import java.util.List;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;

import es.uclm.tfg.priorizacion.assetbase.AssetBaseBuilder;
import es.uclm.tfg.priorizacion.evaluation.SourcesPoc;
import es.uclm.tfg.priorizacion.scenario.generator.CatalogGenerator;
import es.uclm.tfg.priorizacion.scenario.generator.ScenarioGenerator;
import tools.jackson.databind.json.JsonMapper;

/**
 * Command-line entry points:
 * <pre>
 * generate &lt;template.json | profile.json&gt; &lt;output.json&gt; [seed] [T]
 * poc &lt;scenario.json&gt;
 * asset-base [date]
 * </pre>
 * generate takes a sector template (sprint 0) or an organization profile (S1-17, a file with "devices"), which
 * gives a catalogue of devices with their layers. The seed and T (YYYY-MM-DD) default to the template's; the asset base date defaults to today. With no command the app starts as a normal web server;
 * add --spring.main.web-application-type=none to run a command without it.
 */
@Component
public class CommandRunner implements ApplicationRunner {

	private static final Logger log = LoggerFactory.getLogger(CommandRunner.class);

	private final ScenarioGenerator generator;

	private final SourcesPoc poc;

	private final AssetBaseBuilder assetBase;

	private final CatalogGenerator catalogGenerator;

	private final JsonMapper jsonMapper;

	public CommandRunner(ScenarioGenerator generator, SourcesPoc poc, AssetBaseBuilder assetBase,
			CatalogGenerator catalogGenerator, JsonMapper jsonMapper) {
		this.generator = generator;
		this.catalogGenerator = catalogGenerator;
		this.jsonMapper = jsonMapper;
		this.poc = poc;
		this.assetBase = assetBase;
	}

	@Override
	public void run(ApplicationArguments args) {
		List<String> words = args.getNonOptionArgs();
		if (words.isEmpty()) {
			return;
		}
		try {
			switch (words.getFirst()) {
				case "generate" -> {
					require(words, 3, "generate <template.json | profile.json> <output.json> [seed] [T as YYYY-MM-DD]");
					Path input = Path.of(words.get(1));
					Long seed = words.size() > 3 ? Long.valueOf(words.get(3)) : null;
					LocalDate t = words.size() > 4 ? LocalDate.parse(words.get(4)) : null;
					if (jsonMapper.readTree(input.toFile()).has("devices")) {
						catalogGenerator.generate(input, Path.of(words.get(2)), seed, t);
					} else {
						generator.generate(input, Path.of(words.get(2)), seed, t);
					}
				}
				case "poc" -> {
					require(words, 2, "poc <scenario.json>");
					poc.run(Path.of(words.get(1)));
				}
				case "asset-base" -> assetBase.build(words.size() > 1 ? LocalDate.parse(words.get(1)) : LocalDate.now());
				default -> log.error("Unknown command '{}'. Use: generate | poc | asset-base", words.getFirst());
			}
		}
		catch (UnsupportedOperationException notYet) {
			log.warn("Not implemented yet: {}", notYet.getMessage());
		}
	}

	private static void require(List<String> words, int count, String usage) {
		if (words.size() < count) {
			throw new IllegalArgumentException("Usage: " + usage);
		}
	}

}
