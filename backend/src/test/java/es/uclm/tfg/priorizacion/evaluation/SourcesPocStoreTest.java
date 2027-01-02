package es.uclm.tfg.priorizacion.evaluation;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;

import java.time.Instant;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.data.jpa.test.autoconfigure.DataJpaTest;
import org.springframework.boot.jdbc.test.autoconfigure.AutoConfigureTestDatabase;
import org.springframework.context.annotation.Import;

import es.uclm.tfg.priorizacion.control.Control;
import es.uclm.tfg.priorizacion.control.ControlCoverage;
import es.uclm.tfg.priorizacion.control.ControlCoverageRepository;
import es.uclm.tfg.priorizacion.resolution.Resolutions;
import es.uclm.tfg.priorizacion.scenario.Component;
import es.uclm.tfg.priorizacion.scenario.ComponentRepository;
import es.uclm.tfg.priorizacion.scenario.Exposure;
import es.uclm.tfg.priorizacion.scenario.MageritLevel;
import es.uclm.tfg.priorizacion.scenario.ScenarioFile;
import es.uclm.tfg.priorizacion.scenario.ScenarioFile.ComponentEntry;
import es.uclm.tfg.priorizacion.scenario.ScenarioFile.ServiceEntry;
import es.uclm.tfg.priorizacion.vulnerability.Cve;
import es.uclm.tfg.priorizacion.vulnerability.Finding;
import es.uclm.tfg.priorizacion.vulnerability.FindingRepository;
import jakarta.persistence.EntityManager;

/**
 * S1-7: saving a scenario file keeps the controls of each service and which programs are web applications. S3-2:
 * saving it again keeps the CVEs already resolved. Uses the local database, like the app; each test is rolled back at
 * the end.
 */
@DataJpaTest
@AutoConfigureTestDatabase(replace = AutoConfigureTestDatabase.Replace.NONE)
@Import({ SourcesPocStore.class, Resolutions.class })
class SourcesPocStoreTest {

	private static final String CODE = "test-s1-7";

	@Autowired
	private SourcesPocStore store;

	@Autowired
	private ControlCoverageRepository coverageRepository;

	@Autowired
	private ComponentRepository componentRepository;

	@Autowired
	private FindingRepository findingRepository;

	@Autowired
	private Resolutions resolutions;

	@Autowired
	private EntityManager entityManager;

	@Test
	void savesTheControlsOfEachServiceAndTheWebApplications() {
		store.save(file(Map.of("NETWORK_SEGREGATION", 50, "WEB_APPLICATION_FIREWALL", 100)), List.of(), Map.of(),
				List.of(), List.of());

		assertThat(coverageRepository.findByServiceScenarioCode(CODE))
				.extracting(c -> c.getService().getCode(), ControlCoverage::getControl, ControlCoverage::getCoverage)
				.containsExactlyInAnyOrder(
						tuple("S01", Control.NETWORK_SEGREGATION, 50),
						tuple("S01", Control.WEB_APPLICATION_FIREWALL, 100));
		assertThat(componentRepository.findByScenarioCodeOrderByCode(CODE))
				.extracting(Component::getCode, Component::isWebApplication)
				.containsExactly(tuple("C01", false), tuple("C02", true));
	}

	/** Acceptance criterion of S3-2: the resolved CVEs stay when the same catalogue is loaded again. */
	@Test
	void theResolvedCvesStayWhenTheCatalogueIsLoadedAgain() {
		List<Cve> cves = List.of(new Cve("CVE-2099-3001", Instant.parse("2025-01-01T00:00:00Z")),
				new Cve("CVE-2099-3002", Instant.parse("2025-01-01T00:00:00Z")));
		Map<String, List<String>> found = Map.of("C02", List.of("CVE-2099-3001", "CVE-2099-3002"));
		Long firstId = store.save(file(Map.of()), cves, found, List.of(), List.of()).getId();
		resolutions.change(CODE, "CVE-2099-3001", true);
		// Each load of the application starts with nothing in memory
		entityManager.flush();
		entityManager.clear();

		Long secondId = store.save(file(Map.of()), cves, found, List.of(), List.of()).getId();

		assertThat(secondId).isNotEqualTo(firstId);
		assertThat(resolutions.resolved(CODE)).containsExactly("CVE-2099-3001");
		assertThat(resolutions.pending(CODE, findingRepository.findByComponentScenarioId(secondId)))
				.extracting((Finding f) -> f.getCve().getId())
				.containsExactly("CVE-2099-3002");
	}

	@Test
	void anUnknownControlIsRejected() {
		ScenarioFile file = file(Map.of("FIREWALL", 50));

		assertThatThrownBy(() -> store.save(file, List.of(), Map.of(), List.of(), List.of()))
				.isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("S01")
				.hasMessageContaining("FIREWALL");
	}

	/** Ubuntu with Apache on it, a web application; the corporate web uses Apache. */
	private static ScenarioFile file(Map<String, Integer> controls) {
		return new ScenarioFile(CODE, "Prueba de S1-7", null, LocalDate.of(2026, 5, 1), null,
				List.of(new ServiceEntry("S01", "Web corporativa", MageritLevel.MEDIUM, MageritLevel.HIGH,
						MageritLevel.HIGH, Exposure.DMZ, List.of("C02"), controls)),
				List.of(new ComponentEntry("C01", "Ubuntu 22.04 LTS",
								"cpe:2.3:o:canonical:ubuntu_linux:22.04:*:*:*:lts:*:*:*", "22.04", "manual", null, null),
						new ComponentEntry("C02", "Apache HTTP Server",
								"cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*", "2.4.58", "manual", "C01", true)),
				null)
				.normalized();
	}

}
