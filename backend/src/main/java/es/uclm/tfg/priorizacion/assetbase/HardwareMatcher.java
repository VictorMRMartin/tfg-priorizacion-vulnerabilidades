package es.uclm.tfg.priorizacion.assetbase;

import java.util.List;
import java.util.Optional;

/**
 * Finds a linuxhw model in the NVD CPE dictionary. NVD names follow a regular pattern: the model as hardware
 * (thinkpad_t470) and its firmware with a suffix (thinkpad_t470_firmware); HPE servers add "_server".
 * The model keys go first and the family keys only if none matched; among each, the first key (the longest) that
 * has a firmware name wins, and if no key has one, the first with a hardware name.
 */
public class HardwareMatcher {

	private static final List<String> HARDWARE_SUFFIXES = List.of("", "_server");

	private static final List<String> FIRMWARE_SUFFIXES = List.of("_firmware", "_server_firmware", "_bios_firmware",
			"_bios", "_system_firmware");

	private final CpeDictionary dictionary;

	public HardwareMatcher(CpeDictionary dictionary) {
		this.dictionary = dictionary;
	}

	public Optional<HardwareMatch> match(String vendor, String series, String model) {
		return match(List.of(vendor), series, model);
	}

	/** Tries each NVD vendor in order (Hewlett-Packard models are under "hp" or "hpe"). */
	public Optional<HardwareMatch> match(List<String> vendors, String series, String model) {
		ModelKeys keys = ModelNames.keys(series, model);
		return best(vendors, keys.model(), false).or(() -> best(vendors, keys.family(), true));
	}

	private Optional<HardwareMatch> best(List<String> vendors, List<String> keys, boolean family) {
		HardwareMatch hardwareOnly = null;
		for (String vendor : vendors) {
			String firstHardware = null;
			for (String key : keys) {
				String hardware = product("h", vendor, key, HARDWARE_SUFFIXES);
				String firmware = product("o", vendor, key, FIRMWARE_SUFFIXES);
				if (firmware != null) {
					// A firmware key without hardware of its own keeps the longer one found before it:
					// thinkpad_t14s_firmware goes with thinkpad_t14s_gen_1
					String withHardware = hardware != null ? hardware : firstHardware;
					return Optional.of(new HardwareMatch(vendor, key, withHardware, firmware, family));
				}
				if (hardware != null && firstHardware == null) {
					firstHardware = hardware;
				}
				if (hardware != null && hardwareOnly == null) {
					hardwareOnly = new HardwareMatch(vendor, key, hardware, null, family);
				}
			}
		}
		return Optional.ofNullable(hardwareOnly);
	}

	/**
	 * The product named key + suffix. A one-word key is a model code, which NVD sometimes puts at the end of a longer
	 * name (nuc10i3fnh in nuc_10_performance_kit_nuc10i3fnh_firmware): that name is taken if there is no exact one.
	 */
	private String product(String part, String vendor, String key, List<String> suffixes) {
		for (String suffix : suffixes) {
			if (dictionary.contains(part, vendor, key + suffix)) {
				return key + suffix;
			}
		}
		if (!key.contains("_")) {
			for (String suffix : suffixes) {
				String longer = dictionary.endingWith(part, vendor, "_" + key + suffix);
				if (longer != null) {
					return longer;
				}
			}
		}
		return null;
	}

}
