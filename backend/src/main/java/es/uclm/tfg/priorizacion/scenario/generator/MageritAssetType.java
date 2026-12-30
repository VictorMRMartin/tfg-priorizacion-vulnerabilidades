package es.uclm.tfg.priorizacion.scenario.generator;

import java.util.Arrays;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;

/**
 * The asset types of MAGERIT v3, book II ("Catálogo de elementos", section 2), that the functions of the catalogue
 * correspond to (S2-5). Written as MAGERIT nests them: [SW] software, [std] off the shelf, [dbms] database
 * management system gives SW.std.dbms. Only the types the catalogue uses are here; a function with any other code
 * does not load.
 * <p>
 * MAGERIT v4 (2026) has no such detailed catalogue, only general types of asset, and those are the ones shown (S3-1).
 */
public enum MageritAssetType {

	SW_STD("SW.std", "software estándar (off the shelf)"),
	SW_STD_WWW("SW.std.www", "servidor de presentación"),
	SW_STD_APP("SW.std.app", "servidor de aplicaciones"),
	SW_STD_EMAIL_CLIENT("SW.std.email_client", "cliente de correo electrónico"),
	SW_STD_EMAIL_SERVER("SW.std.email_server", "servidor de correo electrónico"),
	SW_STD_FILE("SW.std.file", "servidor de ficheros"),
	SW_STD_DBMS("SW.std.dbms", "sistema de gestión de bases de datos"),
	SW_STD_TS("SW.std.ts", "servidor de terminales"),
	SW_STD_BACKUP("SW.std.backup", "sistema de backup"),
	S_FTP("S.ftp", "transferencia de ficheros"),
	S_DIR("S.dir", "servicio de directorio"),
	HW_BP("HW.bp", "dispositivo de frontera"),
	HW_NETWORK("HW.network", "soporte de la red"),
	HW_NETWORK_FIREWALL("HW.network.firewall", "cortafuegos"),
	HW_PERIPHERAL_PRINT("HW.peripheral.print", "medios de impresión");

	private final String code;
	private final String label;

	MageritAssetType(String code, String label) {
		this.code = code;
		this.label = label;
	}

	/** As MAGERIT writes it, e.g. SW.std.dbms; the JSON of the catalogue uses it. */
	@JsonValue
	public String code() {
		return code;
	}

	/** Its name in book II, in Spanish. */
	public String label() {
		return label;
	}

	/**
	 * The general type of MAGERIT v4 (section 4.1.2.2) it belongs to, in Spanish. V4 puts the security devices, like
	 * a firewall, with the hardware, and the local network and the VPN with the networks.
	 */
	public String generalType() {
		return switch (this) {
			case SW_STD, SW_STD_WWW, SW_STD_APP, SW_STD_EMAIL_CLIENT, SW_STD_EMAIL_SERVER, SW_STD_FILE, SW_STD_DBMS,
					SW_STD_TS, SW_STD_BACKUP -> "Aplicaciones informáticas (software)";
			case HW_NETWORK_FIREWALL, HW_PERIPHERAL_PRINT -> "Equipos informáticos (hardware)";
			case HW_BP, HW_NETWORK -> "Redes y comunicaciones";
			case S_FTP, S_DIR -> "Servicios auxiliares";
		};
	}

	/** @throws IllegalArgumentException if the catalogue does not use that type */
	@JsonCreator
	public static MageritAssetType of(String code) {
		return Arrays.stream(values()).filter(t -> t.code.equals(code)).findFirst()
				.orElseThrow(() -> new IllegalArgumentException("Unknown MAGERIT asset type '" + code + "'"));
	}

}
