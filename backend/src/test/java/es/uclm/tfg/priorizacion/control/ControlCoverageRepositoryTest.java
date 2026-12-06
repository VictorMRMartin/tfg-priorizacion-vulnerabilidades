package es.uclm.tfg.priorizacion.control;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.jpa.test.autoconfigure.DataJpaTest;
import org.springframework.boot.jdbc.test.autoconfigure.AutoConfigureTestDatabase;

import es.uclm.tfg.priorizacion.scenario.BusinessService;
import es.uclm.tfg.priorizacion.scenario.Scenario;
import es.uclm.tfg.priorizacion.scenario.ScenarioExamples;
import es.uclm.tfg.priorizacion.scenario.ScenarioRepository;
import jakarta.persistence.EntityManager;

/**
 * S1-7: the coverage of each control in each service (migration V4) in PostgreSQL. Uses the local database, like
 * the app; each test is rolled back at the end.
 */
@DataJpaTest
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
class ControlCoverageRepositoryTest {

	@Autowired
	private ScenarioRepository scenarioRepository;

	@Autowired
	private ControlCoverageRepository coverageRepository;

	@Autowired
	private EntityManager entityManager;

	@Test
	void savesTheCoverageOfEachControlInEachService() {
		Scenario scenario = scenarioRepository.saveAndFlush(ScenarioExamples.layered());
		ControlExamples.declareWeb(scenario.getServices().getFirst(), coverageRepository);
		coverageRepository.flush();
		entityManager.clear();

		assertThat(coverageRepository.findByServiceScenarioCode(ScenarioExamples.CODE))
				.extracting(c -> c.getService().getCode(), ControlCoverage::getControl, ControlCoverage::getCoverage)
				.containsExactlyInAnyOrder(
						tuple("S01", Control.VULNERABILITY_MANAGEMENT, 60),
						tuple("S01", Control.NETWORK_SEGREGATION, 50),
						tuple("S01", Control.WEB_APPLICATION_FIREWALL, 100));
	}

	@Test
	void aChangedCoverageIsKept() {
		Scenario scenario = scenarioRepository.saveAndFlush(ScenarioExamples.layered());
		BusinessService web = scenario.getServices().getFirst();
		ControlExamples.declareWeb(web, coverageRepository);
		coverageRepository.findByServiceAndControl(web, Control.NETWORK_SEGREGATION).orElseThrow().change(100);
		coverageRepository.flush();
		entityManager.clear();

		BusinessService loaded = scenarioRepository.findByCode(ScenarioExamples.CODE).orElseThrow().getServices()
				.getFirst();
		assertThat(coverageRepository.findByServiceAndControl(loaded, Control.NETWORK_SEGREGATION))
				.hasValueSatisfying(c -> assertThat(c.getCoverage()).isEqualTo(100));
		assertThat(coverageRepository.findByServiceAndControl(loaded, Control.SECURE_AUTHENTICATION)).isEmpty();
	}

	@Test
	void deletingAScenarioDeletesTheCoverageOfItsServices() {
		Scenario scenario = scenarioRepository.saveAndFlush(ScenarioExamples.layered());
		ControlExamples.declareWeb(scenario.getServices().getFirst(), coverageRepository);
		coverageRepository.flush();
		long rows = coverageRepository.count();
		entityManager.clear();

		scenarioRepository.delete(scenarioRepository.findByCode(ScenarioExamples.CODE).orElseThrow());
		scenarioRepository.flush();
		entityManager.clear();

		assertThat(coverageRepository.count()).isEqualTo(rows - 3);
	}

}
