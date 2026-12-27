package es.uclm.tfg.priorizacion.evaluation;

import java.nio.file.Path;
import java.time.Instant;
import java.time.LocalDate;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.UnaryOperator;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import es.uclm.tfg.priorizacion.scenario.ScenarioFile;
import es.uclm.tfg.priorizacion.scenario.generator.CatalogGenerator;
import jakarta.annotation.PreDestroy;

/**
 * Generates a catalogue from a profile and loads it in the background (S2-1), as the commands generate and poc do
 * one after the other, so the web page does not wait for NVD. One load at a time: NVD allows few requests, and two
 * loads would only queue for it. The status of each load lives in memory while the backend runs; if it stops, the
 * load can be started again (the same code replaces the catalogue, RF-24).
 */
@Service
public class CatalogLoads {

	private static final Logger log = LoggerFactory.getLogger(CatalogLoads.class);

	/**
	 * What to generate and load.
	 * @param seed          null = the profile's
	 * @param referenceDate T; null = the profile's
	 * @param code          the code to save it under; null = the one the generator gives it
	 */
	public record Request(String profile, Long seed, LocalDate referenceDate, String code) {
	}

	/** The two halves of a load: generate and write the catalogue, then load it. Tests give their own. */
	interface Steps {

		/** Generates the catalogue and writes its escenario.json. */
		Generated generate(Request request);

		/** Loads escenario.json into the database, telling progress where it is. */
		SourcesPoc.Result load(Path scenarioFile, SourcesPoc.Progress progress);
	}

	/** A catalogue generated and written: its code and its file. */
	record Generated(String code, Path file) {
	}

	public enum State {
		RUNNING, DONE, FAILED
	}

	/**
	 * A load as the page sees it.
	 * @param seed          the seed asked for; null = the profile's
	 * @param referenceDate the T asked for; null = the profile's
	 * @param step          the step it is at (or was at when it failed); null when done
	 * @param done          for NVD, how many components it has asked for, of total
	 * @param scenario      the code of the catalogue: the one asked for, or the generator's once generated
	 */
	public record Status(long id, String profile, Long seed, LocalDate referenceDate, State state, LoadStep step,
			int done, int total, String scenario, Integer components, Integer cves, Integer findings, String error,
			Instant started, Instant finished) {

		private Status at(LoadStep newStep, int newDone, int newTotal) {
			return new Status(id, profile, seed, referenceDate, state, newStep, newDone, newTotal, scenario, components,
					cves, findings, error, started, finished);
		}

		private Status generated(String code) {
			return new Status(id, profile, seed, referenceDate, state, step, done, total, code, components, cves,
					findings, error, started, finished);
		}

		private Status finished(SourcesPoc.Result result) {
			return new Status(id, profile, seed, referenceDate, State.DONE, null, total, total, result.code(),
					result.components(), result.cves(), result.findings(), null, started, Instant.now());
		}

		private Status failed(String message) {
			return new Status(id, profile, seed, referenceDate, State.FAILED, step, done, total, scenario, components,
					cves, findings, message, started, Instant.now());
		}
	}

	/** Thrown by {@link #start} when another load is running. */
	public static class LoadRunningException extends RuntimeException {

		private final Status running;

		public LoadRunningException(Status running) {
			super("Load " + running.id() + " of '" + running.profile() + "' is still running");
			this.running = running;
		}

		public Status running() {
			return running;
		}
	}

	private final Steps steps;

	private final ExecutorService executor;

	private final Map<Long, Status> loads = new ConcurrentHashMap<>();

	private final AtomicLong lastId = new AtomicLong();

	/** The id of the load running now, or null. */
	private Long running;

	@Autowired
	public CatalogLoads(CatalogGenerator generator, SourcesPoc poc) {
		this(new Steps() {
			public Generated generate(Request request) {
				ScenarioFile catalogue = generator.catalogue(request.profile(), request.seed(), request.referenceDate());
				if (request.code() != null) {
					catalogue = catalogue.withCode(request.code());
				}
				return new Generated(catalogue.code(), generator.write(catalogue));
			}

			public SourcesPoc.Result load(Path scenarioFile, SourcesPoc.Progress progress) {
				return poc.run(scenarioFile, progress);
			}
		}, Executors.newSingleThreadExecutor(task -> new Thread(task, "catalogue-load")));
	}

	CatalogLoads(Steps steps, ExecutorService executor) {
		this.steps = steps;
		this.executor = executor;
	}

	/**
	 * Starts generating and loading a catalogue, and answers at once with its status.
	 * @throws LoadRunningException if another load is running
	 */
	public synchronized Status start(Request request) {
		if (running != null) {
			throw new LoadRunningException(loads.get(running));
		}
		long id = lastId.incrementAndGet();
		Status status = new Status(id, request.profile(), request.seed(), request.referenceDate(), State.RUNNING,
				LoadStep.GENERATE, 0, 1, request.code(), null, null, null, null, Instant.now(), null);
		loads.put(id, status);
		running = id;
		executor.execute(() -> run(id, request));
		return status;
	}

	/** The status of a load, if there is one with this id. */
	public Optional<Status> status(long id) {
		return Optional.ofNullable(loads.get(id));
	}

	/** Every load since the backend started, the latest first. */
	public List<Status> all() {
		return loads.values().stream().sorted(Comparator.comparingLong(Status::id).reversed()).toList();
	}

	private void run(long id, Request request) {
		UnaryOperator<Status> end;
		try {
			Generated generated = steps.generate(request);
			update(id, status -> status.generated(generated.code()));
			SourcesPoc.Result result = steps.load(generated.file(),
					(step, done, total) -> update(id, status -> status.at(step, done, total)));
			log.info("Load {}: catalogue '{}' loaded, {} CVEs and {} findings", id, result.code(), result.cves(),
					result.findings());
			end = status -> status.finished(result);
		} catch (RuntimeException e) {
			log.error("Load {} of '{}' failed", id, request.profile(), e);
			String message = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
			end = status -> status.failed(message);
		}
		// Over and free in one go: whoever sees it over can start the next one
		synchronized (this) {
			update(id, end);
			running = null;
		}
	}

	private void update(long id, UnaryOperator<Status> change) {
		loads.computeIfPresent(id, (key, status) -> change.apply(status));
	}

	@PreDestroy
	void stop() {
		executor.shutdownNow();
	}

}
