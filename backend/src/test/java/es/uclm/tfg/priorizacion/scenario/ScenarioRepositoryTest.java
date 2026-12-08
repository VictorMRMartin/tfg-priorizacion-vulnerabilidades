package es.uclm.tfg.priorizacion.scenario;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

import java.time.Instant;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.jpa.test.autoconfigure.DataJpaTest;
import org.springframework.boot.jdbc.test.autoconfigure.AutoConfigureTestDatabase;

import es.uclm.tfg.priorizacion.vulnerability.Cve;
import es.uclm.tfg.priorizacion.vulnerability.CveRepository;
import es.uclm.tfg.priorizacion.vulnerability.Finding;
import es.uclm.tfg.priorizacion.vulnerability.FindingRepository;
import jakarta.persistence.EntityManager;

/**
 * Services, components and their layers (migration V3) and the web applications (V4) in PostgreSQL. Uses the
 * local database, like the app; each test is rolled back at the end.
 */
@DataJpaTest
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
class ScenarioRepositoryTest {

	@Autowired
	private ScenarioRepository scenarioRepository;

	@Autowired
	private ComponentRepository componentRepository;

	@Autowired
	private BusinessServiceRepository serviceRepository;

	@Autowired
	private CveRepository cveRepository;

	@Autowired
	private FindingRepository findingRepository;

	@Autowired
	private EntityManager entityManager;

	@Test
	void savesServicesWithTheirValuationAndComponentsWithTheirLayers() {
		scenarioRepository.saveAndFlush(ScenarioExamples.layered());
		entityManager.clear();

		Scenario loaded = scenarioRepository.findByCode(ScenarioExamples.CODE).orElseThrow();

		assertThat(loaded.getComponents())
				.extracting(Component::getCode, Component::getType)
				.containsExactly(
						tuple("C01", ComponentType.HARDWARE),
						tuple("C02", ComponentType.OS_FIRMWARE),
						tuple("C03", ComponentType.OS_FIRMWARE),
						tuple("C04", ComponentType.APPLICATION),
						tuple("C05", ComponentType.APPLICATION));
		BusinessService web = loaded.getServices().getFirst();
		assertThat(web.getCode()).isEqualTo("S01");
		assertThat(web.getComponents()).extracting(Component::getCode).containsExactly("C04");
		assertThat(web.allComponents()).extracting(Component::getCode).containsExactly("C04", "C03", "C02", "C01");
		assertThat(web.criticality()).isEqualTo(Criticality.HIGH);
		assertThat(web.getExposure()).isEqualTo(Exposure.DMZ);
	}

	/**
	 * The layer under a component is loaded lazily: the stack has to go down to the device even when the layers
	 * under it are not loaded yet, as when the ranking reads a big scenario.
	 */
	@Test
	void theStackGoesDownThroughLayersNotLoadedYet() {
		Scenario scenario = scenarioRepository.saveAndFlush(ScenarioExamples.layered());
		Long apacheId = scenario.getComponents().get(3).getId();
		entityManager.clear();

		Component apache = componentRepository.findById(apacheId).orElseThrow();

		assertThat(apache.stack()).extracting(Component::getCode).containsExactly("C04", "C03", "C02", "C01");
	}

	/** S1-7 (migration V4): which programs are web applications is kept. */
	@Test
	void savesWhichProgramsAreWebApplications() {
		scenarioRepository.saveAndFlush(ScenarioExamples.layered());
		entityManager.clear();

		Scenario loaded = scenarioRepository.findByCode(ScenarioExamples.CODE).orElseThrow();

		assertThat(loaded.getComponents()).filteredOn(Component::isWebApplication)
				.extracting(Component::getCode).containsExactly("C04");
	}

	@Test
	void deletingAScenarioDeletesItsServicesComponentsAndFindings() {
		Cve cve = cveRepository.saveAndFlush(new Cve("CVE-2099-0006", Instant.parse("2024-01-01T00:00:00Z")));
		Scenario scenario = scenarioRepository.saveAndFlush(ScenarioExamples.layered());
		Component apache = scenario.getComponents().get(3);
		findingRepository.saveAndFlush(new Finding(apache, cve));
		long services = serviceRepository.count();
		long components = componentRepository.count();
		long findings = findingRepository.count();
		entityManager.clear();

		scenarioRepository.delete(scenarioRepository.findByCode(ScenarioExamples.CODE).orElseThrow());
		scenarioRepository.flush();
		entityManager.clear();

		assertThat(serviceRepository.count()).isEqualTo(services - 2);
		assertThat(componentRepository.count()).isEqualTo(components - 5);
		assertThat(findingRepository.count()).isEqualTo(findings - 1);
	}

}
