package es.uclm.tfg.priorizacion.scenario.generator;

import java.time.LocalDate;
import java.util.List;
import java.util.Map;

import com.fasterxml.jackson.annotation.JsonInclude;

import es.uclm.tfg.priorizacion.scenario.Exposure;

/**
 * scenarios/perfiles/&lt;profile&gt;.json: the devices of an organization of some size and the services they give,
 * without assuming its business. The generator draws the models and the systems with the seed. The first ones were
 * written by hand (S1-17); the page «Perfiles» writes the copies a security manager makes of them (S2-4).
 * @param basedOn          the profile this one was copied from in the page «Perfiles»; null = one written by hand,
 *                         which the page copies but never changes
 * @param patchDelayMonths every layer takes its version as of T minus this many months, unless its group says
 *                         otherwise for that layer
 * @param assetBase        the folder of data/asset-base/ (and of data/raw/nvd-cpe/) to draw the devices from
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record OrganizationProfile(
		String description,
		String code,
		String name,
		String basedOn,
		String sector,
		LocalDate referenceDate,
		Long seed,
		Integer patchDelayMonths,
		String assetBase,
		List<DeviceGroup> devices,
		List<ServiceSpec> services) {

	/**
	 * A group of alike devices: count devices of these equipment types (Server, Notebook, Desktop, Mini Pc,
	 * All In One) and these makers, each with one of these systems (drawn), the programs of these catalogue
	 * functions (servers) and these endoflife.date programs (workstations).
	 * @param role             what the devices are for, e.g. "puesto"; a service can use every device of a role
	 * @param label            how the devices are named, numbered when there are several: "Puesto 03"
	 * @param vendors          the makers to draw from, as equipment.csv names them (Dell, Hewlett-Packard...), each
	 *                         as likely as the others; null = every maker with models of these types
	 * @param excludeModels    regular expression of the models of these types that do not fit the group, e.g. the
	 *                         IoT gateways that linuxhw files as Mini Pc are no workstations (S2-1); null = none
	 * @param products         the product chosen for some of these functions (S3-1), as the vendor_product of one of
	 *                         the function's candidates, e.g. base-datos: mariadb_mariadb; every device of the group
	 *                         has it. The functions that are not here draw theirs with the seed
	 * @param patchDelayMonths the patch delay of each layer of these devices; a missing one is the profile's
	 */
	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record DeviceGroup(String role, String label, int count, List<String> types, List<String> vendors,
			String excludeModels, List<SoftwareChoice> systems, List<String> functions,
			@JsonInclude(JsonInclude.Include.NON_EMPTY) Map<String, String> products, List<SoftwareChoice> programs,
			LayerDelays patchDelayMonths) {

		public List<String> functions() {
			return functions == null ? List.of() : functions;
		}

		public Map<String, String> products() {
			return products == null ? Map.of() : products;
		}

		public List<SoftwareChoice> programs() {
			return programs == null ? List.of() : programs;
		}
	}

	/** Months of patch delay of the firmware, the system and the programs of a device; null = the profile's. */
	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record LayerDelays(Integer firmware, Integer system, Integer programs) {
	}

	/**
	 * A system or program of endoflife.date.
	 * @param product  its endoflife.date name, e.g. ubuntu
	 * @param branches regular expression the branch must match, e.g. only the LTS ones of Ubuntu; null = any
	 * @param cpe      how NVD names it, with {branch}, {branchId}, {version}, {build} and {nvdVersion} in place of
	 *                 the values of {@link VersionRules}; null = the endoflife.date CPE with {version}
	 */
	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record SoftwareChoice(String product, String branches, String cpe) {
	}

	/**
	 * A service: the components it uses directly are those of these catalogue functions (on whatever device has
	 * them) and the top ones (programs, or the system) of every device of these roles.
	 * @param c        MAGERIT confidentiality: MB, B, M, A or MA; i and d the same for integrity and availability
	 * @param controls how much of each control the service has, 0-100 %, as in the scenario file; optional
	 */
	@JsonInclude(JsonInclude.Include.NON_NULL)
	public record ServiceSpec(String name, Exposure exposure, String c, String i, String d, List<String> functions,
			List<String> roles, Map<String, Integer> controls) {

		public List<String> functions() {
			return functions == null ? List.of() : functions;
		}

		public List<String> roles() {
			return roles == null ? List.of() : roles;
		}
	}

}
