package es.uclm.tfg.priorizacion.scenario;

import java.util.Collection;
import java.util.Comparator;

/** Where a service sits in the network, from the most exposed to the least. */
public enum Exposure {
	DMZ, LAN, ISOLATED;

	/** The most exposed of these positions (DMZ before LAN before ISOLATED); null if there are none. */
	public static Exposure mostExposed(Collection<Exposure> exposures) {
		return exposures.stream().min(Comparator.naturalOrder()).orElse(null);
	}
}
