package es.uclm.tfg.priorizacion.scenario.generator;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import es.uclm.tfg.priorizacion.config.AppProperties;
import es.uclm.tfg.priorizacion.control.Control;
import es.uclm.tfg.priorizacion.scenario.Exposure;
import tools.jackson.databind.json.JsonMapper;

/**
 * Reads and writes the profiles of scenarios/perfiles/ for the page «Perfiles» (S2-4). A security manager copies
 * one of the profiles written by hand and changes its servers, workstations and services; the copy is saved next to
 * them, so «Generar catálogo» offers it. The profiles written by hand are never changed.
 */
@Component
public class ProfileFiles {

	private static final Logger log = LoggerFactory.getLogger(ProfileFiles.class);

	/** The coverage of each control in a new service: the middle point, as in the profiles written by hand (S1-7). */
	static final int DEFAULT_COVERAGE = 50;

	private final AppProperties properties;

	private final JsonMapper jsonMapper;

	private final CatalogGenerator generator;

	public ProfileFiles(AppProperties properties, JsonMapper jsonMapper, CatalogGenerator generator) {
		this.properties = properties;
		this.jsonMapper = jsonMapper;
		this.generator = generator;
	}

	/** Thrown when a save would change a profile written by hand. */
	public static class HandWrittenProfileException extends RuntimeException {

		public HandWrittenProfileException(String code) {
			super("The profile '" + code + "' was written by hand and is not changed here: copy it instead");
		}
	}

	/** The profile with this code, if scenarios/perfiles/ has it. */
	public Optional<OrganizationProfile> read(String code) {
		if (!generator.hasProfile(code)) {
			return Optional.empty();
		}
		return Optional.of(jsonMapper.readValue(path(code).toFile(), OrganizationProfile.class));
	}

	/**
	 * Saves a profile made in the page as scenarios/perfiles/&lt;code&gt;.json, replacing the one with its code if it
	 * was made in the page too. A new service gets every control at {@value #DEFAULT_COVERAGE} %, the WAF only if it
	 * is in the DMZ and uses a web application. Before writing, the catalogue is generated in memory with its seed
	 * and T, so a profile that cannot be generated is never saved.
	 * @return the profile saved, with the controls of its new services
	 * @throws IllegalArgumentException    if the check finds problems, it names no profile it was copied from, another
	 *                                     profile has its name, or it cannot be generated
	 * @throws HandWrittenProfileException if its code is that of a profile written by hand
	 */
	public OrganizationProfile save(OrganizationProfile profile) {
		FunctionCatalog catalog = generator.functionCatalog();
		ProfileCheck.Result check = ProfileCheck.of(profile, catalog);
		if (!check.ok()) {
			throw new IllegalArgumentException(String.join("; ", check.problems()));
		}
		if (profile.basedOn() == null || profile.basedOn().isBlank()) {
			throw new IllegalArgumentException("A profile made here names the profile it was copied from (basedOn)");
		}
		Optional<OrganizationProfile> existing = read(profile.code());
		if (existing.isPresent() && existing.get().basedOn() == null) {
			throw new HandWrittenProfileException(profile.code());
		}
		for (OrganizationProfile other : generator.profiles()) {
			if (!other.code().equals(profile.code()) && other.name().trim().equalsIgnoreCase(profile.name().trim())) {
				throw new IllegalArgumentException("The profile '" + other.code() + "' is already called '"
						+ other.name() + "'");
			}
		}

		OrganizationProfile toSave = withControls(profile, catalog);
		try {
			generator.catalogue(toSave, null, null);
		} catch (IllegalStateException | IllegalArgumentException e) {
			throw new IllegalArgumentException("The profile cannot be generated: " + e.getMessage(), e);
		}
		Path file = path(profile.code());
		try {
			Files.writeString(file, jsonMapper.writerWithDefaultPrettyPrinter().writeValueAsString(toSave));
		} catch (IOException e) {
			throw new UncheckedIOException("Could not write " + file, e);
		}
		log.info("Saved the profile '{}' (copied from '{}') in {}", toSave.code(), toSave.basedOn(),
				file.toAbsolutePath().normalize());
		return toSave;
	}

	/** The profile with every service that has no controls given the default ones. */
	static OrganizationProfile withControls(OrganizationProfile profile, FunctionCatalog catalog) {
		List<OrganizationProfile.ServiceSpec> services = profile.services().stream()
				.map(s -> s.controls() != null ? s
						: new OrganizationProfile.ServiceSpec(s.name(), s.exposure(), s.c(), s.i(), s.d(), s.functions(),
								s.roles(), defaultControls(s, catalog)))
				.toList();
		return new OrganizationProfile(profile.description(), profile.code(), profile.name(), profile.basedOn(),
				profile.sector(), profile.referenceDate(), profile.seed(), profile.patchDelayMonths(), profile.assetBase(),
				profile.devices(), services);
	}

	/** Every control at the default coverage; the WAF only for a service in the DMZ with a web application. */
	static Map<String, Integer> defaultControls(OrganizationProfile.ServiceSpec service, FunctionCatalog catalog) {
		Map<String, Integer> controls = new LinkedHashMap<>();
		controls.put(Control.VULNERABILITY_MANAGEMENT.name(), DEFAULT_COVERAGE);
		controls.put(Control.NETWORK_SEGREGATION.name(), DEFAULT_COVERAGE);
		controls.put(Control.SECURE_AUTHENTICATION.name(), DEFAULT_COVERAGE);
		boolean web = service.functions().stream()
				.anyMatch(f -> catalog.function(f).candidates().stream().anyMatch(FunctionCatalog.Candidate::isWebApplication));
		if (service.exposure() == Exposure.DMZ && web) {
			controls.put(Control.WEB_APPLICATION_FIREWALL.name(), DEFAULT_COVERAGE);
		}
		return controls;
	}

	private Path path(String code) {
		return properties.scenariosPath().resolve("perfiles").resolve(code + ".json");
	}

}
