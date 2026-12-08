package es.uclm.tfg.priorizacion.assetbase;

/**
 * A model found in the NVD CPE dictionary: the key that matched and the hardware and firmware product names
 * (either may be null, not both). family: NVD only had the model's family ("thinkpad_x1_carbon" for an X1 Carbon
 * 7th), so its CVEs may belong to other generations too.
 */
public record HardwareMatch(String vendor, String key, String hardwareProduct, String firmwareProduct,
		boolean family) {

	/** cpe:2.3:h:{vendor}:{product}, without version: the generator picks the version later. */
	public String hardwareCpe() {
		return hardwareProduct == null ? null : "cpe:2.3:h:" + vendor + ":" + hardwareProduct;
	}

	/** cpe:2.3:o:{vendor}:{product}: the firmware, where NVD lists most of a computer's CVEs. */
	public String firmwareCpe() {
		return firmwareProduct == null ? null : "cpe:2.3:o:" + vendor + ":" + firmwareProduct;
	}

}
