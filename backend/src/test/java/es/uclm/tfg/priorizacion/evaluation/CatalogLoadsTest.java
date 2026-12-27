package es.uclm.tfg.priorizacion.evaluation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.file.Path;
import java.time.LocalDate;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import es.uclm.tfg.priorizacion.evaluation.CatalogLoads.State;
import es.uclm.tfg.priorizacion.evaluation.CatalogLoads.Status;

/**
 * S2-1: loading a catalogue in the background, with invented steps instead of the generator and NVD. The load waits
 * in NVD until the test lets it go, so the test sees it running.
 */
class CatalogLoadsTest {

	private static final LocalDate T = LocalDate.of(2026, 5, 1);

	private final CountDownLatch inNvd = new CountDownLatch(1);

	private final CountDownLatch letGo = new CountDownLatch(1);

	private final ExecutorService executor = Executors.newSingleThreadExecutor();

	/** Lets any load still waiting go, and waits for it to end (not interrupting it, which would fail its wait). */
	@AfterEach
	void stop() throws InterruptedException {
		letGo.countDown();
		executor.shutdown();
		assertThat(executor.awaitTermination(5, TimeUnit.SECONDS)).isTrue();
	}

	/** Generates pequena-s7, asks NVD for 2 of 3 components, waits, then saves 10 CVEs in 40 findings. */
	private final CatalogLoads.Steps steps = new CatalogLoads.Steps() {
		public CatalogLoads.Generated generate(CatalogLoads.Request request) {
			if (request.profile().equals("broken")) {
				throw new IllegalStateException("'windows' has no supported branch on 2019-01-01");
			}
			return new CatalogLoads.Generated(request.profile() + "-s" + request.seed(), Path.of("escenario.json"));
		}

		public SourcesPoc.Result load(Path scenarioFile, SourcesPoc.Progress progress) {
			progress.step(LoadStep.NVD, 2, 3);
			inNvd.countDown();
			await(letGo);
			progress.step(LoadStep.SAVE, 0, 1);
			return new SourcesPoc.Result("pequena-s7", 3, 10, 40);
		}
	};

	private final CatalogLoads loads = new CatalogLoads(steps, executor);

	@Test
	void aLoadSaysWhereItIsAndThenWhatItLoaded() throws InterruptedException {
		Status started = loads.start(request("pequena", 7L, T));
		assertThat(started.state()).isEqualTo(State.RUNNING);
		assertThat(started.step()).isEqualTo(LoadStep.GENERATE);

		await(inNvd);
		Status inProgress = loads.status(started.id()).orElseThrow();
		assertThat(inProgress.scenario()).isEqualTo("pequena-s7");
		assertThat(inProgress.step()).isEqualTo(LoadStep.NVD);
		assertThat(inProgress.done()).isEqualTo(2);
		assertThat(inProgress.total()).isEqualTo(3);

		letGo.countDown();
		Status done = waitUntilOver(started.id());
		assertThat(done.state()).isEqualTo(State.DONE);
		assertThat(done.step()).isNull();
		assertThat(done.cves()).isEqualTo(10);
		assertThat(done.findings()).isEqualTo(40);
		assertThat(done.finished()).isNotNull();
	}

	@Test
	void onlyOneLoadAtATime() {
		Status first = loads.start(request("pequena", 7L, T));
		await(inNvd);

		assertThatThrownBy(() -> loads.start(request("mediana", null, null)))
				.isInstanceOf(CatalogLoads.LoadRunningException.class)
				.satisfies(e -> assertThat(((CatalogLoads.LoadRunningException) e).running().id()).isEqualTo(first.id()));

		letGo.countDown();
		waitUntilOver(first.id());
		assertThat(loads.start(request("mediana", null, null)).state()).as("once the first is over").isEqualTo(State.RUNNING);
	}

	@Test
	void aFailedLoadSaysWhyAndLetsTheNextOneStart() {
		Status failed = waitUntilOver(loads.start(request("broken", null, T)).id());
		assertThat(failed.state()).isEqualTo(State.FAILED);
		assertThat(failed.step()).isEqualTo(LoadStep.GENERATE);
		assertThat(failed.error()).contains("no supported branch");

		Status next = loads.start(request("pequena", 7L, T));
		assertThat(loads.all()).extracting(Status::id).containsExactly(next.id(), failed.id());
	}

	@Test
	void aCodeAskedForIsTheLoadsFromTheStart() {
		Status started = loads.start(new CatalogLoads.Request("pequena", null, null, "mi-pyme"));
		assertThat(started.scenario()).isEqualTo("mi-pyme");
	}

	private static CatalogLoads.Request request(String profile, Long seed, LocalDate referenceDate) {
		return new CatalogLoads.Request(profile, seed, referenceDate, null);
	}

	private Status waitUntilOver(long id) {
		long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
		while (System.nanoTime() < end) {
			Status status = loads.status(id).orElseThrow();
			if (status.state() != State.RUNNING) {
				return status;
			}
			Thread.onSpinWait();
		}
		throw new AssertionError("Load " + id + " still running after 5 s");
	}

	private static void await(CountDownLatch latch) {
		try {
			if (!latch.await(5, TimeUnit.SECONDS)) {
				throw new AssertionError("Waited 5 s in vain");
			}
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw new AssertionError(e);
		}
	}

}
