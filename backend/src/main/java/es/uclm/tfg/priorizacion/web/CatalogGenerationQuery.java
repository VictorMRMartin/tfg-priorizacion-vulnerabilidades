package es.uclm.tfg.priorizacion.web;

import java.time.Clock;
import java.time.LocalDate;
import java.util.List;
import java.util.regex.Pattern;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import es.uclm.tfg.priorizacion.evaluation.CatalogLoads;
import es.uclm.tfg.priorizacion.scenario.ScenarioFile;
import es.uclm.tfg.priorizacion.scenario.ScenarioRepository;
import es.uclm.tfg.priorizacion.scenario.generator.CatalogGenerator;

/**
 * What the page «Generar catálogo» asks for (S2-1): the profiles, a preview of the catalogue of one, and loading
 * it in the background under the code chosen. Turns the generator's and the loads' errors into HTTP answers.
 */
@Service
public class CatalogGenerationQuery {

	/** The first day with EPSS scores (FIRST published them from 14 April 2021). */
	static final LocalDate FIRST_EPSS_DAY = LocalDate.of(2021, 4, 14);

	/** A code the user writes is the name of a folder of scenarios/, so nothing that could leave it. */
	private static final Pattern CATALOGUE_CODE = Pattern.compile("[a-z0-9][a-z0-9-]{0,39}");

	private final CatalogGenerator generator;

	private final CatalogLoads loads;

	private final ScenarioRepository scenarios;

	private final Clock clock;

	@Autowired
	public CatalogGenerationQuery(CatalogGenerator generator, CatalogLoads loads, ScenarioRepository scenarios) {
		this(generator, loads, scenarios, Clock.systemDefaultZone());
	}

	CatalogGenerationQuery(CatalogGenerator generator, CatalogLoads loads, ScenarioRepository scenarios, Clock clock) {
		this.generator = generator;
		this.loads = loads;
		this.scenarios = scenarios;
		this.clock = clock;
	}

	public List<ProfileView> profiles() {
		return generator.profiles().stream().map(ProfileView::of).toList();
	}

	/**
	 * The catalogue of a profile with this seed and T, generated and not saved.
	 * @throws ResponseStatusException 404 if there is no such profile, 400 if T is outside the days with EPSS, the
	 *         code is not valid, or the profile cannot be generated on that T (e.g. a system with no supported branch
	 *         then)
	 */
	public CatalogPreviewView preview(String profile, GenerationRequest request) {
		check(profile, request);
		ScenarioFile catalogue;
		try {
			catalogue = generator.catalogue(profile, request.seed(), request.referenceDate());
		} catch (IllegalStateException | IllegalArgumentException e) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage(), e);
		}
		if (request.code() != null) {
			catalogue = catalogue.withCode(request.code());
		}
		return CatalogPreviewView.of(profile, catalogue, scenarios.findByCode(catalogue.code()).isPresent());
	}

	/**
	 * Starts generating and loading the catalogue of a profile in the background.
	 * @throws ResponseStatusException 404 if there is no such profile, 400 for a T outside the days with EPSS or a
	 *         code that is not valid, 409 if another load is running
	 */
	public CatalogLoads.Status load(String profile, GenerationRequest request) {
		check(profile, request);
		try {
			return loads.start(new CatalogLoads.Request(profile, request.seed(), request.referenceDate(),
					request.code()));
		} catch (CatalogLoads.LoadRunningException e) {
			throw new ResponseStatusException(HttpStatus.CONFLICT, e.getMessage(), e);
		}
	}

	public List<CatalogLoads.Status> loads() {
		return loads.all();
	}

	/** @throws ResponseStatusException 404 if there is no load with this id */
	public CatalogLoads.Status load(long id) {
		return loads.status(id)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "No load " + id));
	}

	/** Checks everything before generating, so a load does not fail later in the background for a wrong request. */
	private void check(String profile, GenerationRequest request) {
		if (!generator.hasProfile(profile)) {
			throw new ResponseStatusException(HttpStatus.NOT_FOUND, "No profile '" + profile + "'");
		}
		checkDay(request.referenceDate());
		checkCode(request.code());
	}

	/** A catalogue code names its folder in scenarios/: lowercase letters, digits and hyphens, never perfiles. */
	private void checkCode(String code) {
		if (code != null && (!CATALOGUE_CODE.matcher(code).matches() || code.equals("perfiles"))) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "The code '" + code
					+ "' is not valid: up to 40 lowercase letters, digits and hyphens, starting with a letter or digit");
		}
	}

	/** T must be a day with EPSS scores: from the first one to today. null is the profile's T. */
	private void checkDay(LocalDate t) {
		if (t != null && (t.isBefore(FIRST_EPSS_DAY) || t.isAfter(LocalDate.now(clock)))) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
					"T must be between " + FIRST_EPSS_DAY + " (first EPSS scores) and today");
		}
	}

}
