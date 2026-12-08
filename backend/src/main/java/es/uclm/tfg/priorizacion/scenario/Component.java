package es.uclm.tfg.priorizacion.scenario;

import java.util.ArrayList;
import java.util.List;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.ManyToOne;

/**
 * A product at one version in a scenario, identified by its CPE: a program, an operating system, a firmware or
 * a device (S1-6; in sprint 0 it was an "asset" that also carried the business valuation, now in
 * BusinessService). Layers: a program runs on an operating system, the system on the device's firmware and the
 * firmware on the device.
 */
@Entity
public class Component {

	@Id
	@GeneratedValue(strategy = GenerationType.IDENTITY)
	private Long id;

	@ManyToOne(fetch = FetchType.LAZY, optional = false)
	private Scenario scenario;

	/** Short id inside the scenario, e.g. C01. */
	private String code;

	private String name;

	/** Exact CPE 2.3 name, e.g. cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:* */
	private String cpe;

	private String version;

	/** Where the version came from: git tag, Docker Hub, Maven Central, npm, endoflife.date, manual. */
	private String versionSource;

	@Enumerated(EnumType.STRING)
	@Column(name = "component_type")
	private ComponentType type;

	/** The layer under this one; null for a device, or when the scenario does not say. */
	@ManyToOne(fetch = FetchType.LAZY)
	private Component runsOn;

	/** A program that serves web pages or a web API: the WAF only counts on these (S1-7). */
	private boolean webApplication;

	protected Component() {
	}

	/** The type comes from the CPE (a, o or h). */
	public Component(String code, String name, String cpe, String version, String versionSource) {
		this.code = code;
		this.name = name;
		this.cpe = cpe;
		this.version = version;
		this.versionSource = versionSource;
		this.type = ComponentType.fromCpe(cpe);
	}

	/** This component runs on another one: a program on a system, a system on a firmware, a firmware on a device. */
	public void runOn(Component lower) {
		if (lower == this) {
			throw new IllegalArgumentException(code + " cannot run on itself");
		}
		this.runsOn = lower;
	}

	/** This program serves web pages or a web API, so a WAF can protect it. */
	public void markAsWebApplication() {
		if (type != ComponentType.APPLICATION) {
			throw new IllegalArgumentException(code + " is not a program (" + type + "), so it cannot be a web application");
		}
		this.webApplication = true;
	}

	/**
	 * This component and every layer under it, down to the device: [Apache, Ubuntu, firmware, server]. Through the
	 * getter: a layer not loaded yet is a lazy proxy, whose own field is always null.
	 */
	public List<Component> stack() {
		List<Component> stack = new ArrayList<>();
		for (Component layer = this; layer != null && !stack.contains(layer); layer = layer.getRunsOn()) {
			stack.add(layer);
		}
		return stack;
	}

	public Long getId() {
		return id;
	}

	public Scenario getScenario() {
		return scenario;
	}

	void setScenario(Scenario scenario) {
		this.scenario = scenario;
	}

	public String getCode() {
		return code;
	}

	public String getName() {
		return name;
	}

	public String getCpe() {
		return cpe;
	}

	public String getVersion() {
		return version;
	}

	public String getVersionSource() {
		return versionSource;
	}

	public ComponentType getType() {
		return type;
	}

	public Component getRunsOn() {
		return runsOn;
	}

	public boolean isWebApplication() {
		return webApplication;
	}

	/**
	 * The same component if it has the same id, even when one of the two is a lazy proxy, as happens when a finding
	 * and a service bring it from the database separately. Not saved yet (no id): only itself.
	 */
	@Override
	public boolean equals(Object other) {
		if (this == other) {
			return true;
		}
		return other instanceof Component that && getId() != null && getId().equals(that.getId());
	}

	/** The same for every component, so it does not change when the component is saved and gets its id. */
	@Override
	public int hashCode() {
		return Component.class.hashCode();
	}

}
