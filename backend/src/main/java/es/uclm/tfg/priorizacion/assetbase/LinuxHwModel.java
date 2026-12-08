package es.uclm.tfg.priorizacion.assetbase;

/**
 * A computer model reported to linuxhw/DMI, from its folder Type/Vendor/Series/Model, e.g.
 * Notebook/Lenovo/ThinkPad/ThinkPad T470 W10DG 20JNS5R100.
 */
public record LinuxHwModel(String type, String vendor, String series, String model) {

	public String path() {
		return type + "/" + vendor + "/" + series + "/" + model;
	}

}
