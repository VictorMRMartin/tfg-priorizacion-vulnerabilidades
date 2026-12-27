package es.uclm.tfg.priorizacion.web;

import java.util.List;
import java.util.Objects;

import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import es.uclm.tfg.priorizacion.evaluation.CatalogLoads;

/**
 * REST API of the page «Generar catálogo» (S2-1, RF-35 and RF-24): generate the catalogue of an organization
 * profile from the web, see it before saving, and load it in the background without the command line. Answers
 * JSON.
 */
@RestController
@RequestMapping("/api")
public class CatalogGenerationController {

	private final CatalogGenerationQuery query;

	public CatalogGenerationController(CatalogGenerationQuery query) {
		this.query = query;
	}

	/** GET /api/profiles: the profiles of scenarios/perfiles/, smallest first, with their default seed and T. */
	@GetMapping("/profiles")
	public List<ProfileView> profiles() {
		return query.profiles();
	}

	/**
	 * POST /api/profiles/{profile}/preview with {"seed": 7, "referenceDate": "2026-05-01"} (both optional): the
	 * catalogue it would generate, each device with its layers and CPE, without saving anything.
	 */
	@PostMapping("/profiles/{profile}/preview")
	public CatalogPreviewView preview(@PathVariable String profile,
			@RequestBody(required = false) GenerationRequest request) {
		return query.preview(profile, Objects.requireNonNullElse(request, GenerationRequest.PROFILE_DEFAULTS));
	}

	/**
	 * POST /api/profiles/{profile}/load with the same body: answers at once (202) with the load, which generates
	 * the catalogue, writes scenarios/&lt;code&gt;/escenario.json and loads its findings; 409 if another load is
	 * running.
	 */
	@PostMapping("/profiles/{profile}/load")
	@ResponseStatus(HttpStatus.ACCEPTED)
	public CatalogLoads.Status load(@PathVariable String profile,
			@RequestBody(required = false) GenerationRequest request) {
		return query.load(profile, Objects.requireNonNullElse(request, GenerationRequest.PROFILE_DEFAULTS));
	}

	/** GET /api/loads: every load since the backend started, the latest first. */
	@GetMapping("/loads")
	public List<CatalogLoads.Status> loads() {
		return query.loads();
	}

	/** GET /api/loads/{id}: the step a load is at (for NVD, how many components it has asked for), or its result. */
	@GetMapping("/loads/{id}")
	public CatalogLoads.Status load(@PathVariable long id) {
		return query.load(id);
	}

}
