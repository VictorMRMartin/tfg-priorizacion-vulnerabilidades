package es.uclm.tfg.priorizacion.web;

import java.util.List;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import es.uclm.tfg.priorizacion.scenario.generator.OrganizationProfile;

/**
 * REST API of the page «Perfiles» (S2-4, RF-37): a security manager describes the organization in a profile, its
 * servers, workstations and services, starting from one of the profiles there are. Answers JSON.
 */
@RestController
@RequestMapping("/api")
public class ProfileController {

	private final ProfileQuery query;

	public ProfileController(ProfileQuery query) {
		this.query = query;
	}

	/** GET /api/functions: the functions of the catalogue a server can have and a service can use. */
	@GetMapping("/functions")
	public List<ProfileQuery.FunctionView> functions() {
		return query.functions();
	}

	/** GET /api/profiles/{code}: the whole profile, as scenarios/perfiles/&lt;code&gt;.json has it. */
	@GetMapping("/profiles/{code}")
	public OrganizationProfile profile(@PathVariable String code) {
		return query.profile(code);
	}

	/**
	 * PUT /api/profiles/{code} with the whole profile: checks it, generates its catalogue in memory to be sure it can,
	 * and saves it as scenarios/perfiles/&lt;code&gt;.json; 400 with the reason if not, 409 for a profile written by
	 * hand.
	 */
	@PutMapping("/profiles/{code}")
	public ProfileView save(@PathVariable String code, @RequestBody OrganizationProfile profile) {
		return query.save(code, profile);
	}

}
