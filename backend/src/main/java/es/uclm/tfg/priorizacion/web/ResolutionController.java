package es.uclm.tfg.priorizacion.web;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import jakarta.validation.Valid;

/** REST API of the resolved CVEs of a catalogue and their history (S3-2, RF-38). Answers JSON. */
@RestController
@RequestMapping("/api/scenarios/{scenario}")
public class ResolutionController {

	private final ResolutionQuery query;

	public ResolutionController(ResolutionQuery query) {
		this.query = query;
	}

	/** GET /api/scenarios/{scenario}/resolutions: the resolved CVEs, out of how many, and every change with its time. */
	@GetMapping("/resolutions")
	public ResolutionsView resolutions(@PathVariable String scenario) {
		return query.resolutions(scenario);
	}

	/**
	 * PUT /api/scenarios/{scenario}/cves/{cve}/resolution with {"resolved": true|false}: marks the CVE as resolved in
	 * the whole catalogue or opens it again, and answers as GET /resolutions.
	 */
	@PutMapping("/cves/{cve}/resolution")
	public ResolutionsView change(@PathVariable String scenario, @PathVariable String cve,
			@Valid @RequestBody ResolutionRequest request) {
		return query.change(scenario, cve, request.resolved());
	}

}
