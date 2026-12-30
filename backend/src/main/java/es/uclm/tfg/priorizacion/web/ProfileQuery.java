package es.uclm.tfg.priorizacion.web;

import java.time.Clock;
import java.time.LocalDate;
import java.util.List;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import es.uclm.tfg.priorizacion.scenario.generator.CatalogGenerator;
import es.uclm.tfg.priorizacion.scenario.generator.FunctionCatalog;
import es.uclm.tfg.priorizacion.scenario.generator.OrganizationProfile;
import es.uclm.tfg.priorizacion.scenario.generator.ProfileFiles;

/**
 * What the page «Perfiles» asks for (S2-4): the catalogue functions, a whole profile to copy or change, and saving
 * it. Turns the errors of the check and of the generation into HTTP answers.
 */
@Service
public class ProfileQuery {

	private final CatalogGenerator generator;

	private final ProfileFiles files;

	private final Clock clock;

	@Autowired
	public ProfileQuery(CatalogGenerator generator, ProfileFiles files) {
		this(generator, files, Clock.systemDefaultZone());
	}

	ProfileQuery(CatalogGenerator generator, ProfileFiles files, Clock clock) {
		this.generator = generator;
		this.files = files;
		this.clock = clock;
	}

	/**
	 * A function a server can have and a service can use.
	 * @param mageritType its MAGERIT v3 asset type, e.g. SW.std.dbms (S2-5)
	 * @param mageritName the name of that type in MAGERIT, e.g. "sistema de gestión de bases de datos"
	 * @param products    the products a server can have for it, to choose one (S3-1)
	 */
	public record FunctionView(String id, String name, String assetType, boolean webApplication, String mageritType,
			String mageritName, List<ProductView> products) {

		static FunctionView of(FunctionCatalog.Function function) {
			return new FunctionView(function.id(), function.name(), function.assetType(),
					function.candidates().stream().anyMatch(FunctionCatalog.Candidate::isWebApplication),
					function.mageritType().code(), function.mageritType().label(),
					function.candidates().stream().map(c -> new ProductView(c.key(), c.name())).toList());
		}
	}

	/**
	 * A product of a function.
	 * @param key  what a profile saves when it is chosen, e.g. apache_http_server
	 * @param name how the page shows it, e.g. Apache HTTP Server
	 */
	public record ProductView(String key, String name) {
	}

	public List<FunctionView> functions() {
		return generator.functionCatalog().functions().stream().map(FunctionView::of).toList();
	}

	/** @throws ResponseStatusException 404 if there is no such profile */
	public OrganizationProfile profile(String code) {
		return files.read(code)
				.orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "No profile '" + code + "'"));
	}

	/**
	 * Saves a profile made in the page under this code.
	 * @throws ResponseStatusException 400 if its code is not this one, its T is outside the days with EPSS, or it is
	 *         not valid or cannot be generated; 409 if the code is that of a profile written by hand
	 */
	public ProfileView save(String code, OrganizationProfile profile) {
		if (!code.equals(profile.code())) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
					"The profile's code '" + profile.code() + "' is not '" + code + "'");
		}
		LocalDate t = profile.referenceDate();
		if (t != null && (t.isBefore(CatalogGenerationQuery.FIRST_EPSS_DAY) || t.isAfter(LocalDate.now(clock)))) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
					"T must be between " + CatalogGenerationQuery.FIRST_EPSS_DAY + " (first EPSS scores) and today");
		}
		try {
			return ProfileView.of(files.save(profile));
		} catch (ProfileFiles.HandWrittenProfileException e) {
			throw new ResponseStatusException(HttpStatus.CONFLICT, e.getMessage(), e);
		} catch (IllegalArgumentException e) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage(), e);
		}
	}

}
