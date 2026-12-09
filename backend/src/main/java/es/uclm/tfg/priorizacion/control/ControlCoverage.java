package es.uclm.tfg.priorizacion.control;

import es.uclm.tfg.priorizacion.scenario.BusinessService;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;

/**
 * How much of a control the organisation applies to a service, 0-100 % (S1-7). A control a service has no row for
 * counts as 0. Deleting the service (or its scenario) deletes its rows in the database (on delete cascade).
 */
@Entity
@Table(name = "service_control")
public class ControlCoverage {

	@Id
	@GeneratedValue(strategy = GenerationType.IDENTITY)
	private Long id;

	@ManyToOne(fetch = FetchType.LAZY, optional = false)
	private BusinessService service;

	@Enumerated(EnumType.STRING)
	private Control control;

	private int coverage;

	protected ControlCoverage() {
	}

	/** @throws IllegalArgumentException if the coverage is outside 0-100 */
	public ControlCoverage(BusinessService service, Control control, int coverage) {
		this.service = service;
		this.control = control;
		change(coverage);
	}

	/** The security manager says how much of the control the service has now (S1-7, S1-10). */
	public void change(int coverage) {
		if (coverage < 0 || coverage > 100) {
			throw new IllegalArgumentException("The coverage of " + control.getCode() + " in " + service.getCode()
					+ " must be between 0 and 100 %, not " + coverage);
		}
		this.coverage = coverage;
	}

	public Long getId() {
		return id;
	}

	public BusinessService getService() {
		return service;
	}

	public Control getControl() {
		return control;
	}

	public int getCoverage() {
		return coverage;
	}

}
