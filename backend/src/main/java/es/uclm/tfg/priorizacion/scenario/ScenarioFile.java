package es.uclm.tfg.priorizacion.scenario;

import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Contents of a scenario file (escenario.json), as written by the generator or by hand. Component names match
 * the JSON keys, so Jackson fills it without extra configuration.
 * <p>
 * Since sprint 1 (S1-6) a file has services (with their valuation) and components (with the layer each one runs
 * on). A sprint 0 file has assets instead; {@link #normalized()} turns it into services and components, so the
 * old scenarios still load.
 */
public record ScenarioFile(
		String code,
		String name,
		String sector,
		LocalDate referenceDate,
		Long seed,
		List<ServiceEntry> services,
		List<ComponentEntry> components,
		List<AssetEntry> assets) {

	/**
	 * A service: its valuation, its exposure, the codes of the components it uses directly and how much of each
	 * control it has, 0-100 %, by the control's name, e.g. "WEB_APPLICATION_FIREWALL": 100 (S1-7; optional, a
	 * missing control is 0). The names are checked when the scenario is saved (package control).
	 */
	public record ServiceEntry(
			String code,
			String name,
			MageritLevel confidentiality,
			MageritLevel integrity,
			MageritLevel availability,
			Exposure exposure,
			List<String> components,
			Map<String, Integer> controls) {

		public Map<String, Integer> controls() {
			return controls == null ? Map.of() : controls;
		}
	}

	/**
	 * A component: one product version (CPE), the code of the component it runs on (null for a device) and, for a
	 * program, whether it is a web application (S1-7; optional, false if missing).
	 */
	public record ComponentEntry(
			String code,
			String name,
			String cpe,
			String version,
			String versionSource,
			String runsOn,
			Boolean webApplication) {

		public boolean isWebApplication() {
			return Boolean.TRUE.equals(webApplication);
		}
	}

	/** Sprint 0 format: one business function served by one product version (CPE), with the valuation. */
	public record AssetEntry(
			String code,
			String businessFunction,
			String assetType,
			String cpe,
			String version,
			String versionSource,
			Exposure exposure,
			MageritLevel confidentiality,
			MageritLevel integrity,
			MageritLevel availability,
			Criticality criticality) {
	}

	/**
	 * The file in the sprint 1 format, checked: a sprint 0 file becomes one service per business function
	 * (worth the highest valuation of its assets in each dimension, placed where the most exposed one was) with
	 * one component per asset.
	 * @throws IllegalArgumentException if a service has no components or uses one that does not exist, a code
	 *         is repeated, or the layers point to a missing component or run on each other in a circle
	 */
	public ScenarioFile normalized() {
		ScenarioFile file = isEmpty(components) && !isEmpty(assets) ? fromAssets()
				: new ScenarioFile(code, name, sector, referenceDate, seed, Objects.requireNonNullElse(services, List.of()),
						Objects.requireNonNullElse(components, List.of()), List.of());
		file.check();
		return file;
	}

	/** The same catalogue under another code, e.g. the one written on the page «Generar catálogo» (S2-1). */
	public ScenarioFile withCode(String newCode) {
		return new ScenarioFile(newCode, name, sector, referenceDate, seed, services, components, assets);
	}

	/** The component with this code. */
	public ComponentEntry component(String code) {
		return components.stream().filter(c -> c.code().equals(code)).findFirst()
				.orElseThrow(() -> new IllegalArgumentException("Scenario '" + this.code + "' has no component " + code));
	}

	/** The codes of the component and of every layer under it: [Apache, Ubuntu, firmware, server]. */
	public List<String> stack(String componentCode) {
		List<String> stack = new ArrayList<>();
		for (String layer = componentCode; layer != null; layer = component(layer).runsOn()) {
			if (stack.contains(layer)) {
				throw new IllegalArgumentException("Scenario '" + code + "': the layers under " + componentCode
						+ " run on each other in a circle " + stack);
			}
			stack.add(layer);
		}
		return stack;
	}

	/** The services a CVE in this component reaches: those using it or anything that runs on it. */
	public List<ServiceEntry> servicesOf(String componentCode) {
		return servicesByComponent().getOrDefault(componentCode, List.of());
	}

	/**
	 * {@link #servicesOf} for every component at once, by its code, in the order of the services. Each service
	 * goes down the layers of its components once, so a big catalogue (S1-17: 300 workstations in one service)
	 * does not repeat it for each of its thousands of findings.
	 */
	public Map<String, List<ServiceEntry>> servicesByComponent() {
		Map<String, String> runsOn = new HashMap<>();
		Map<String, List<ServiceEntry>> byComponent = new LinkedHashMap<>();
		for (ComponentEntry component : components) {
			runsOn.put(component.code(), component.runsOn());
			byComponent.put(component.code(), new ArrayList<>());
		}
		for (ServiceEntry service : services) {
			Set<String> reached = new HashSet<>();
			for (String used : service.components()) {
				String layer = used;
				while (layer != null && reached.add(layer)) {
					byComponent.computeIfAbsent(layer, code -> new ArrayList<>()).add(service);
					layer = runsOn.get(layer);
				}
			}
		}
		return byComponent;
	}

	private ScenarioFile fromAssets() {
		Map<String, List<AssetEntry>> byFunction = new LinkedHashMap<>();
		for (AssetEntry asset : assets) {
			byFunction.computeIfAbsent(asset.businessFunction(), function -> new ArrayList<>()).add(asset);
		}
		List<ServiceEntry> newServices = new ArrayList<>();
		for (Map.Entry<String, List<AssetEntry>> function : byFunction.entrySet()) {
			List<AssetEntry> own = function.getValue();
			newServices.add(new ServiceEntry(
					"S%02d".formatted(newServices.size() + 1),
					function.getKey(),
					highest(own.stream().map(AssetEntry::confidentiality).toList()),
					highest(own.stream().map(AssetEntry::integrity).toList()),
					highest(own.stream().map(AssetEntry::availability).toList()),
					own.stream().map(AssetEntry::exposure).min(Comparator.naturalOrder()).orElseThrow(),
					own.stream().map(AssetEntry::code).toList(),
					null));
		}
		List<ComponentEntry> newComponents = assets.stream()
				.map(a -> new ComponentEntry(a.code(), productName(a.cpe()), a.cpe(), a.version(), a.versionSource(),
						null, null))
				.toList();
		return new ScenarioFile(code, name, sector, referenceDate, seed, newServices, newComponents, List.of());
	}

	private void check() {
		Set<String> codes = new HashSet<>();
		for (ComponentEntry component : components) {
			if (!codes.add(component.code())) {
				throw new IllegalArgumentException("Scenario '" + code + "' repeats the component code "
						+ component.code());
			}
		}
		for (ComponentEntry component : components) {
			if (component.runsOn() != null && !codes.contains(component.runsOn())) {
				throw new IllegalArgumentException("Scenario '" + code + "': " + component.code()
						+ " runs on " + component.runsOn() + ", which is not one of its components");
			}
			stack(component.code());
			if (component.isWebApplication() && ComponentType.fromCpe(component.cpe()) != ComponentType.APPLICATION) {
				throw new IllegalArgumentException("Scenario '" + code + "': " + component.code()
						+ " is not a program, so it cannot be a web application");
			}
		}
		Set<String> serviceCodes = new HashSet<>();
		for (ServiceEntry service : services) {
			if (!serviceCodes.add(service.code())) {
				throw new IllegalArgumentException("Scenario '" + code + "' repeats the service code " + service.code());
			}
			if (isEmpty(service.components())) {
				throw new IllegalArgumentException("Scenario '" + code + "': service " + service.code()
						+ " uses no component");
			}
			for (String used : service.components()) {
				if (!codes.contains(used)) {
					throw new IllegalArgumentException("Scenario '" + code + "': service " + service.code()
							+ " uses " + used + ", which is not one of its components");
				}
			}
			service.controls().forEach((control, coverage) -> {
				if (coverage == null || coverage < 0 || coverage > 100) {
					throw new IllegalArgumentException("Scenario '" + code + "': the coverage of " + control
							+ " in service " + service.code() + " must be between 0 and 100 %, not " + coverage);
				}
			});
		}
	}

	private static MageritLevel highest(List<MageritLevel> levels) {
		return levels.stream().max(Comparator.naturalOrder()).orElseThrow();
	}

	/** cpe:2.3:a:apache:http_server:2.4.58:... -> "http server". */
	private static String productName(String cpe) {
		String[] fields = cpe.split(":");
		return fields.length > 4 ? fields[4].replace('_', ' ') : cpe;
	}

	private static boolean isEmpty(List<?> list) {
		return list == null || list.isEmpty();
	}

}
