package es.uclm.tfg.priorizacion.scenario;

/** What a component is, as the "part" of its CPE 2.3 name says: a, o or h. */
public enum ComponentType {
	/** a: a program (Apache, PHP, PrestaShop). */
	APPLICATION,
	/** o: an operating system or a firmware (Ubuntu, the firmware of a server or a router). */
	OS_FIRMWARE,
	/** h: a device (a server, a router, a printer). Its CVEs usually come through its firmware. */
	HARDWARE;

	/** cpe:2.3:a:apache:http_server:2.4.58:... -> APPLICATION, and so on. */
	public static ComponentType fromCpe(String cpe) {
		String[] fields = cpe.split(":");
		if (fields.length < 3 || !fields[0].equals("cpe") || !fields[1].equals("2.3")) {
			throw new IllegalArgumentException("'" + cpe + "' is not a CPE 2.3 name (cpe:2.3:part:vendor:product:...)");
		}
		return switch (fields[2]) {
			case "a" -> APPLICATION;
			case "o" -> OS_FIRMWARE;
			case "h" -> HARDWARE;
			default -> throw new IllegalArgumentException("Unknown CPE part '" + fields[2] + "' in '" + cpe
					+ "' (use a, o or h)");
		};
	}
}
