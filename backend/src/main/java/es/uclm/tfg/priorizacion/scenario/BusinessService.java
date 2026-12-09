package es.uclm.tfg.priorizacion.scenario;

import java.util.ArrayList;
import java.util.List;

import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.JoinTable;
import jakarta.persistence.ManyToMany;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.OrderBy;
import jakarta.persistence.Table;

/**
 * What has value for the organisation: the online shop, the mail, the intranet (S1-6). As in MARISMA and
 * MAGERIT, the valuation (C, I and D) and the exposure belong to the service, not to each program. Called
 * BusinessService in the code so it does not clash with Spring's @Service; "servicio" in the documents.
 */
@Entity
@Table(name = "service")
public class BusinessService {

	@Id
	@GeneratedValue(strategy = GenerationType.IDENTITY)
	private Long id;

	@ManyToOne(fetch = FetchType.LAZY, optional = false)
	private Scenario scenario;

	/** Short id inside the scenario, e.g. S01. */
	private String code;

	private String name;

	@Enumerated(EnumType.STRING)
	private MageritLevel confidentiality;

	@Enumerated(EnumType.STRING)
	private MageritLevel integrity;

	@Enumerated(EnumType.STRING)
	private MageritLevel availability;

	@Enumerated(EnumType.STRING)
	private Exposure exposure;

	/** The components the service uses directly; the layers under them count too (allComponents). */
	@ManyToMany
	@JoinTable(name = "service_component", joinColumns = @JoinColumn(name = "service_id"),
			inverseJoinColumns = @JoinColumn(name = "component_id"))
	@OrderBy("code")
	private List<Component> components = new ArrayList<>();

	protected BusinessService() {
	}

	public BusinessService(String code, String name, MageritLevel confidentiality, MageritLevel integrity,
			MageritLevel availability, Exposure exposure) {
		this.code = code;
		this.name = name;
		revalue(confidentiality, integrity, availability, exposure);
	}

	public void addComponent(Component component) {
		if (!components.contains(component)) {
			components.add(component);
		}
	}

	/** The security manager changes how much the service is worth and where it sits (S1-6, S1-10). */
	public void revalue(MageritLevel confidentiality, MageritLevel integrity, MageritLevel availability,
			Exposure exposure) {
		this.confidentiality = confidentiality;
		this.integrity = integrity;
		this.availability = availability;
		this.exposure = exposure;
	}

	/**
	 * Every component a CVE can hit the service through: its components and the layers under them (Apache,
	 * Ubuntu, the firmware and the server), each once, in that order.
	 */
	public List<Component> allComponents() {
		List<Component> all = new ArrayList<>();
		ComponentSet seen = new ComponentSet();
		for (Component component : components) {
			for (Component layer : component.stack()) {
				if (seen.add(layer)) {
					all.add(layer);
				}
			}
		}
		return List.copyOf(all);
	}

	/** Derived, as in sprint 0: the highest of C, I and D. */
	public Criticality criticality() {
		return Criticality.of(confidentiality, integrity, availability);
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

	public MageritLevel getConfidentiality() {
		return confidentiality;
	}

	public MageritLevel getIntegrity() {
		return integrity;
	}

	public MageritLevel getAvailability() {
		return availability;
	}

	public Exposure getExposure() {
		return exposure;
	}

	public List<Component> getComponents() {
		return components;
	}

}
