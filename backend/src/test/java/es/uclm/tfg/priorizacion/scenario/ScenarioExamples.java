package es.uclm.tfg.priorizacion.scenario;

import java.time.LocalDate;

/** Scenarios built in code for the tests that need them in the database. */
public final class ScenarioExamples {

	/** A code no real scenario uses, so the tests never touch the scenarios loaded by hand. */
	public static final String CODE = "test-s1-6";

	private ScenarioExamples() {
	}

	/**
	 * A Dell PowerEdge R240 with its firmware and Ubuntu 22.04; on Ubuntu, Apache serves the corporate web
	 * (S01) and OpenSSH the remote access (S02). The same layers as scenarios/prueba/escenario.json. Apache is a
	 * web application (S1-7).
	 */
	public static Scenario layered() {
		Scenario scenario = new Scenario(CODE, "Prueba de S1-6", null, LocalDate.of(2026, 5, 1), null);
		Component server = scenario.addComponent(new Component("C01", "Dell PowerEdge R240",
				"cpe:2.3:h:dell:poweredge_r240:-:*:*:*:*:*:*:*", "-", "manual"));
		Component firmware = scenario.addComponent(new Component("C02", "Firmware del PowerEdge R240",
				"cpe:2.3:o:dell:poweredge_r240_firmware:2.16.0:*:*:*:*:*:*:*", "2.16.0", "manual"));
		Component ubuntu = scenario.addComponent(new Component("C03", "Ubuntu 22.04 LTS",
				"cpe:2.3:o:canonical:ubuntu_linux:22.04:*:*:*:lts:*:*:*", "22.04", "manual"));
		Component apache = scenario.addComponent(new Component("C04", "Apache HTTP Server",
				"cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*", "2.4.58", "manual"));
		Component openssh = scenario.addComponent(new Component("C05", "OpenSSH",
				"cpe:2.3:a:openbsd:openssh:9.6:-:*:*:*:*:*:*", "9.6", "manual"));
		firmware.runOn(server);
		ubuntu.runOn(firmware);
		apache.runOn(ubuntu);
		openssh.runOn(ubuntu);
		apache.markAsWebApplication();

		scenario.addService(new BusinessService("S01", "Web corporativa", MageritLevel.MEDIUM, MageritLevel.HIGH,
				MageritLevel.HIGH, Exposure.DMZ)).addComponent(apache);
		scenario.addService(new BusinessService("S02", "Acceso remoto", MageritLevel.HIGH, MageritLevel.HIGH,
				MageritLevel.MEDIUM, Exposure.DMZ)).addComponent(openssh);
		return scenario;
	}

}
