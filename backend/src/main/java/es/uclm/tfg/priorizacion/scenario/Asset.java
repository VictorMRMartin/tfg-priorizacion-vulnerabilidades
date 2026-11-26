package es.uclm.tfg.priorizacion.scenario;

import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.ManyToOne;

/** Asset of a scenario: one business function served by one product version (CPE). */
@Entity
public class Asset {

	@Id
	@GeneratedValue(strategy = GenerationType.IDENTITY)
	private Long id;

	@ManyToOne(fetch = FetchType.LAZY, optional = false)
	private Scenario scenario;

	/** Short id inside the scenario, e.g. A01. */
	private String code;

	private String businessFunction;

	private String assetType;

	/** Exact CPE 2.3 name, e.g. cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:* */
	private String cpe;

	private String version;

	/** Where the version's release date came from: git tag, Docker Hub, Maven Central, npm, manual file. */
	private String versionSource;

	@Enumerated(EnumType.STRING)
	private Exposure exposure;

	@Enumerated(EnumType.STRING)
	private MageritLevel confidentiality;

	@Enumerated(EnumType.STRING)
	private MageritLevel integrity;

	@Enumerated(EnumType.STRING)
	private MageritLevel availability;

	@Enumerated(EnumType.STRING)
	private Criticality criticality;

	protected Asset() {
	}

	public Asset(String code, String businessFunction, String assetType, String cpe, String version,
			String versionSource, Exposure exposure, MageritLevel confidentiality, MageritLevel integrity,
			MageritLevel availability, Criticality criticality) {
		this.code = code;
		this.businessFunction = businessFunction;
		this.assetType = assetType;
		this.cpe = cpe;
		this.version = version;
		this.versionSource = versionSource;
		this.exposure = exposure;
		this.confidentiality = confidentiality;
		this.integrity = integrity;
		this.availability = availability;
		this.criticality = criticality;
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

	public String getBusinessFunction() {
		return businessFunction;
	}

	public String getAssetType() {
		return assetType;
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

	public Exposure getExposure() {
		return exposure;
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

	public Criticality getCriticality() {
		return criticality;
	}

}
