package es.uclm.tfg.priorizacion.web;

import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import es.uclm.tfg.priorizacion.scenario.ComponentType;
import es.uclm.tfg.priorizacion.scenario.Exposure;
import es.uclm.tfg.priorizacion.scenario.MageritLevel;
import es.uclm.tfg.priorizacion.scenario.ScenarioFile;
import es.uclm.tfg.priorizacion.scenario.ScenarioFile.ComponentEntry;

/**
 * A catalogue generated and not saved yet (S2-1): what the page «Generar catálogo» shows before saving. Each device
 * with its layers, from the device up (equipo → firmware → sistema → programas), and the services.
 * @param profile the profile it comes from
 * @param exists  true if a catalogue with this code is already loaded: saving replaces it (RF-24)
 */
public record CatalogPreviewView(String profile, String code, String name, LocalDate referenceDate, Long seed,
		boolean exists, int components, List<Device> devices, List<Service> services) {

	/**
	 * A device and every layer on it, the device first.
	 * @param label the device's name in the catalogue, e.g. "Puesto 02"
	 */
	public record Device(String code, String label, List<Layer> layers) {
	}

	/**
	 * One component of a device.
	 * @param name   its name without the device's, e.g. "firmware de Latitude 5420"
	 * @param runsOn the code of the layer under it; null for the device
	 */
	public record Layer(String code, String name, ComponentType type, String cpe, String version,
			String versionSource, String runsOn) {
	}

	/** A service, its valuation and how many components it uses directly. */
	public record Service(String code, String name, Exposure exposure, MageritLevel confidentiality,
			MageritLevel integrity, MageritLevel availability, int components) {
	}

	static CatalogPreviewView of(String profile, ScenarioFile catalogue, boolean exists) {
		Map<String, ComponentEntry> byCode = new HashMap<>();
		catalogue.components().forEach(c -> byCode.put(c.code(), c));

		// Each component under the device at the bottom of its layers, with how far up it is (the device is 0)
		Map<String, List<ComponentEntry>> byDevice = new LinkedHashMap<>();
		Map<String, Integer> height = new HashMap<>();
		for (ComponentEntry component : catalogue.components()) {
			ComponentEntry bottom = component;
			int up = 0;
			while (bottom.runsOn() != null) {
				bottom = byCode.get(bottom.runsOn());
				up++;
			}
			height.put(component.code(), up);
			byDevice.computeIfAbsent(bottom.code(), code -> new ArrayList<>()).add(component);
		}

		List<Device> devices = new ArrayList<>();
		byDevice.forEach((deviceCode, components) -> {
			String deviceName = byCode.get(deviceCode).name();
			List<Layer> layers = components.stream()
					.sorted(Comparator.comparing((ComponentEntry c) -> height.get(c.code())).thenComparing(ComponentEntry::code))
					.map(c -> new Layer(c.code(), withoutDevice(c.name()), ComponentType.fromCpe(c.cpe()), c.cpe(),
							c.version(), c.versionSource(), c.runsOn()))
					.toList();
			devices.add(new Device(deviceCode, device(deviceName), layers));
		});

		List<Service> services = catalogue.services().stream()
				.map(s -> new Service(s.code(), s.name(), s.exposure(), s.confidentiality(), s.integrity(),
						s.availability(), s.components().size()))
				.toList();
		return new CatalogPreviewView(profile, catalogue.code(), catalogue.name(), catalogue.referenceDate(),
				catalogue.seed(), exists, catalogue.components().size(), devices, services);
	}

	/** "Puesto 02 · Dell Latitude 5420" -> "Puesto 02". */
	private static String device(String name) {
		int dot = name.indexOf(" · ");
		return dot < 0 ? name : name.substring(0, dot);
	}

	/** "Puesto 02 · firmware de Latitude 5420" -> "firmware de Latitude 5420". */
	private static String withoutDevice(String name) {
		int dot = name.indexOf(" · ");
		return dot < 0 ? name : name.substring(dot + 3);
	}

}
