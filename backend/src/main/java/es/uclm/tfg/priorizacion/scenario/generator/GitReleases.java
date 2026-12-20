package es.uclm.tfg.priorizacion.scenario.generator;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import es.uclm.tfg.priorizacion.config.AppProperties;

/**
 * Release dates of a product, from the tags of its Git repository.
 * <ul>
 * <li>Cached in scenarios/versions/&lt;vendor&gt;_&lt;product&gt;.csv (version, update, date, tag, source), versioned
 * with the scenarios so they can be reviewed and the same scenario comes out again.</li>
 * <li>Without that file: fetch only the tags (no code) into data/git/&lt;vendor&gt;_&lt;product&gt; with the git
 * command, read each tag's date and keep the tags that match the candidate's pattern.</li>
 * </ul>
 */
@Component
public class GitReleases {

	private static final Logger log = LoggerFactory.getLogger(GitReleases.class);

	private static final String HEADER = "\"version\",\"update\",\"date\",\"tag\",\"source\"";

	private static final Pattern QUOTED = Pattern.compile("\"([^\"]*)\"");

	private final AppProperties properties;

	public GitReleases(AppProperties properties) {
		this.properties = properties;
	}

	/** @throws IllegalStateException if the candidate has no Git repository: its versions come from NVD */
	public List<ReleasedVersion> releases(FunctionCatalog.Candidate candidate) {
		if (!candidate.hasRepo()) {
			throw new IllegalStateException(candidate.key() + " has no Git repository in the function catalogue");
		}
		Path cache = properties.scenariosPath().resolve("versions").resolve(candidate.key() + ".csv");
		if (Files.exists(cache)) {
			return readCsv(cache);
		}
		List<ReleasedVersion> releases = fromGit(candidate);
		writeCsv(cache, releases);
		log.info("{}: {} releases from {} saved in {}", candidate.key(), releases.size(), candidate.repo(), cache);
		return releases;
	}

	private List<ReleasedVersion> fromGit(FunctionCatalog.Candidate candidate) {
		Path dir = properties.dataPath().resolve("git").resolve(candidate.key());
		if (!Files.exists(dir)) {
			git(null, "init", "--bare", "-q", dir.toString());
		}
		git(dir, "fetch", "-q", "--depth=1", "--filter=tree:0", candidate.repo(), "+refs/tags/*:refs/tags/*");
		List<String> lines = git(dir, "for-each-ref", "refs/tags", "--format=%(refname:short)|%(creatordate:short)");

		Pattern pattern = Pattern.compile(candidate.tagPattern());
		List<ReleasedVersion> releases = new ArrayList<>();
		for (String line : lines) {
			String[] parts = line.split("\\|");
			if (parts.length == 2) {
				ReleasedVersion.fromTag(parts[0], LocalDate.parse(parts[1]), pattern, "git:" + candidate.repo())
						.ifPresent(releases::add);
			}
		}
		releases.sort(ReleasedVersion.ORDER);
		return releases;
	}

	/** Runs git (in dir when given) and returns its output lines; fails if git does. */
	private static List<String> git(Path dir, String... args) {
		List<String> command = new ArrayList<>();
		command.add("git");
		if (dir != null) {
			command.add("-C");
			command.add(dir.toString());
		}
		command.addAll(List.of(args));
		try {
			Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
			String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
			if (!process.waitFor(10, TimeUnit.MINUTES) || process.exitValue() != 0) {
				throw new IllegalStateException("git failed: " + String.join(" ", command) + "\n" + output);
			}
			return output.lines().filter(l -> !l.isBlank()).toList();
		} catch (IOException e) {
			throw new UncheckedIOException("Could not run git (is it installed?)", e);
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw new IllegalStateException("Interrupted while running git", e);
		}
	}

	static List<ReleasedVersion> readCsv(Path file) {
		try {
			List<ReleasedVersion> releases = new ArrayList<>();
			for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
				List<String> fields = new ArrayList<>();
				Matcher m = QUOTED.matcher(line);
				while (m.find()) {
					fields.add(m.group(1));
				}
				if (fields.size() == 5 && !fields.get(0).equals("version")) {
					releases.add(new ReleasedVersion(fields.get(0), fields.get(1), LocalDate.parse(fields.get(2)),
							fields.get(3), fields.get(4)));
				}
			}
			return releases;
		} catch (IOException e) {
			throw new UncheckedIOException("Could not read " + file, e);
		}
	}

	static void writeCsv(Path file, List<ReleasedVersion> releases) {
		List<String> lines = new ArrayList<>();
		lines.add(HEADER);
		for (ReleasedVersion r : releases) {
			lines.add(String.join(",", quote(r.version()), quote(r.update()), quote(r.date().toString()),
					quote(r.tag()), quote(r.source())));
		}
		try {
			Files.createDirectories(file.getParent());
			Files.write(file, lines, StandardCharsets.UTF_8);
		} catch (IOException e) {
			throw new UncheckedIOException("Could not write " + file, e);
		}
	}

	private static String quote(String value) {
		return "\"" + value + "\"";
	}

}
