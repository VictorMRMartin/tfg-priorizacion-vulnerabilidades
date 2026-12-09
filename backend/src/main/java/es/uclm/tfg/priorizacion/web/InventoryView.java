package es.uclm.tfg.priorizacion.web;

import java.math.BigDecimal;
import java.util.List;

import es.uclm.tfg.priorizacion.scenario.ComponentType;

/**
 * A component of a catalogue as the Activos page lists it (S1-18): what it is, the device at the bottom of its
 * layers, the services its CVEs reach and its CVEs published before T.
 *
 * @param vendor the vendor in its CPE, e.g. apache
 * @param product the product in its CPE, e.g. http_server
 * @param runsOn the code of the layer under it; null for a device
 * @param device the code of the device at the bottom of its layers (its own for a device)
 * @param services the codes of the services that use it or anything running on it
 * @param cves how many CVEs were found in it, published before T
 * @param maxCvss the highest CVSS among them; null if none has one
 * @param kevAtT how many of them were in KEV on day T
 */
public record InventoryView(
		String code,
		String name,
		ComponentType type,
		String cpe,
		String vendor,
		String product,
		String version,
		String versionSource,
		String runsOn,
		String device,
		boolean webApplication,
		List<String> services,
		int cves,
		BigDecimal maxCvss,
		int kevAtT) {
}
