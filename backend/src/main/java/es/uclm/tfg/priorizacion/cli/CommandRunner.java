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
import es.uclm.tfg.priorizacion.scenario.generator.ScenarioGenerator;

/**
 * Command-line entry points:
 * <pre>
 * generate &lt;template.json&gt; &lt;output.json&gt; [seed] [T]
 * poc &lt;scenario.json&gt;
 * asset-base [date]
 * </pre>
 * The seed and T (YYYY-MM-DD) default to the template's; the asset base date defaults to today. With no command the app starts as a normal web server;
 * add --spring.main.web-application-type=none to run a command without it.
 */
@Component
public class CommandRunner implements ApplicationRunner {

	private static final Logger log = LoggerFactory.getLogger(CommandRunner.class);

	private final ScenarioGenerator generator;

	private final SourcesPoc poc;

	private final AssetBaseBuilder assetBase;

	public CommandRunner(ScenarioGenerator generator, SourcesPoc poc, AssetBaseBuilder assetBase) {
		this.generator = generator;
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
					require(words, 3, "generate <template.json> <output.json> [seed] [T as YYYY-MM-DD]");
					Long seed = words.size() > 3 ? Long.valueOf(words.get(3)) : null;
					LocalDate t = words.size() > 4 ? LocalDate.parse(words.get(4)) : null;
					generator.generate(Path.of(words.get(1)), Path.of(words.get(2)), seed, t);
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
