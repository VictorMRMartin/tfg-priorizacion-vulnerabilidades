package es.uclm.tfg.priorizacion.web;

import java.util.List;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Read-only REST API for the frontend: what the source proof of concept saved. Answers JSON. */
@RestController
@RequestMapping("/api")
public class SourcesController {

	private final SourcesQuery query;

	public SourcesController(SourcesQuery query) {
		this.query = query;
	}

	/** GET /api/assets: every asset with its product and how many CVEs it has before T. */
	@GetMapping("/assets")
	public List<AssetView> assets() {
		return query.assets();
	}

	/** GET /api/findings: every CVE of every asset with its CVSS, EPSS and KEV data. */
	@GetMapping("/findings")
	public List<FindingView> findings() {
		return query.findings();
	}

}
