package es.uclm.tfg.priorizacion.scenario;

import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;

import jakarta.persistence.CascadeType;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.OneToMany;
import jakarta.persistence.OrderBy;

/** Evaluation scenario: the services and components of one organisation at reference date T. */
@Entity
public class Scenario {

	@Id
	@GeneratedValue(strategy = GenerationType.IDENTITY)
	private Long id;

	private String code;

	private String name;

	private String sector;

	/** T: CVEs published after it don't exist yet for this scenario. */
	private LocalDate referenceDate;

	/** Seed used by the generator, so the same template gives the same scenario. */
	private Long seed;

	private Instant createdAt = Instant.now();

	@OneToMany(mappedBy = "scenario", cascade = CascadeType.ALL, orphanRemoval = true)
	@OrderBy("code")
	private List<BusinessService> services = new ArrayList<>();

	@OneToMany(mappedBy = "scenario", cascade = CascadeType.ALL, orphanRemoval = true)
	@OrderBy("code")
	private List<Component> components = new ArrayList<>();

	protected Scenario() {
	}

	public Scenario(String code, String name, String sector, LocalDate referenceDate, Long seed) {
		this.code = code;
		this.name = name;
		this.sector = sector;
		this.referenceDate = referenceDate;
		this.seed = seed;
	}

	/** Adds the component to this scenario and returns it, so its layers can be set next. */
	public Component addComponent(Component component) {
		components.add(component);
		component.setScenario(this);
		return component;
	}

	/** Adds the service to this scenario and returns it, so its components can be added next. */
	public BusinessService addService(BusinessService service) {
		services.add(service);
		service.setScenario(this);
		return service;
	}

	public Long getId() {
		return id;
	}

	public String getCode() {
		return code;
	}

	public String getName() {
		return name;
	}

	public String getSector() {
		return sector;
	}

	public LocalDate getReferenceDate() {
		return referenceDate;
	}

	public Long getSeed() {
		return seed;
	}

	public Instant getCreatedAt() {
		return createdAt;
	}

	public List<BusinessService> getServices() {
		return services;
	}

	public List<Component> getComponents() {
		return components;
	}

}
