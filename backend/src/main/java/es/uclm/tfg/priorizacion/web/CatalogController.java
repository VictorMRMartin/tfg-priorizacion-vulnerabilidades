package es.uclm.tfg.priorizacion.web;

import java.util.List;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * REST API of the pages of the web interface (S1-18, RF-19): the catalogues, their components (Activos) and their
 * CVEs (Vulnerabilidades), and one CVE in detail. Read-only; answers JSON.
 */
@RestController
@RequestMapping("/api/scenarios")
public class CatalogController {

	private final CatalogQuery query;

	public CatalogController(CatalogQuery query) {
		this.query = query;
	}

	/** GET /api/scenarios: every catalogue with its T and how many services, components, CVEs and findings it has. */
	@GetMapping
	public List<ScenarioSummaryView> scenarios() {
		return query.scenarios();
	}

	/** GET /api/scenarios/{scenario}/inventory: each component with its device, its services and its CVEs. */
	@GetMapping("/{scenario}/inventory")
	public List<InventoryView> inventory(@PathVariable String scenario) {
		return query.inventory(scenario);
	}

	/**
	 * GET /api/scenarios/{scenario}/cves[?component=C0001]: the CVEs published before T, with their CVSS, EPSS and
	 * KEV on day T; only those of one component if it is given.
	 */
	@GetMapping("/{scenario}/cves")
	public List<CveRowView> cves(@PathVariable String scenario, @RequestParam(required = false) String component) {
		return query.cves(scenario, component);
	}

	/** GET /api/scenarios/{scenario}/cves/{cve}: one CVE with the source and date of each datum and its chains. */
	@GetMapping("/{scenario}/cves/{cve}")
	public CveDetailView cve(@PathVariable String scenario, @PathVariable String cve) {
		return query.cve(scenario, cve);
	}

}
