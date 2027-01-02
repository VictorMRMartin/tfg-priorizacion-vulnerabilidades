package es.uclm.tfg.priorizacion.resolution;

import java.time.Instant;

import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;

/**
 * A CVE marked as resolved in the whole catalogue, or opened again (S3-2, RF-38). Rows are only added, so together
 * they are the history. The catalogue goes by its code, which loading it again keeps.
 */
@Entity
public class ResolutionChange {

	@Id
	@GeneratedValue(strategy = GenerationType.IDENTITY)
	private Long id;

	private String scenarioCode;

	private String cveId;

	/** True = resolved; false = opened again. */
	private boolean resolved;

	private Instant changedAt;

	protected ResolutionChange() {
	}

	public ResolutionChange(String scenarioCode, String cveId, boolean resolved, Instant changedAt) {
		this.scenarioCode = scenarioCode;
		this.cveId = cveId;
		this.resolved = resolved;
		this.changedAt = changedAt;
	}

	public Long getId() {
		return id;
	}

	public String getScenarioCode() {
		return scenarioCode;
	}

	public String getCveId() {
		return cveId;
	}

	public boolean isResolved() {
		return resolved;
	}

	public Instant getChangedAt() {
		return changedAt;
	}

}
