package es.uclm.tfg.priorizacion.web;

import static org.hamcrest.Matchers.contains;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.math.BigDecimal;
import java.time.LocalDate;
import java.time.ZoneOffset;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.annotation.Transactional;

import es.uclm.tfg.priorizacion.scenario.Component;
import es.uclm.tfg.priorizacion.scenario.Scenario;
import es.uclm.tfg.priorizacion.scenario.ScenarioExamples;
import es.uclm.tfg.priorizacion.scenario.ScenarioRepository;
import es.uclm.tfg.priorizacion.vulnerability.Cve;
import es.uclm.tfg.priorizacion.vulnerability.CveRepository;
import es.uclm.tfg.priorizacion.vulnerability.EpssScore;
import es.uclm.tfg.priorizacion.vulnerability.EpssScoreRepository;
import es.uclm.tfg.priorizacion.vulnerability.Finding;
import es.uclm.tfg.priorizacion.vulnerability.FindingRepository;
import es.uclm.tfg.priorizacion.vulnerability.KevEntry;
import es.uclm.tfg.priorizacion.vulnerability.KevEntryRepository;
import jakarta.persistence.EntityManager;

/**
 * S1-18: the API of the pages Catálogos, Activos and Vulnerabilidades and of the detail of a CVE, on the layered
 * example (a Dell server, its firmware, Ubuntu, Apache for S01 and OpenSSH for S02; T = 1 May 2026) with four
 * invented CVEs. Runs against the local PostgreSQL; each test is rolled back at the end.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Transactional
class CatalogControllerTest {

	private static final String CODE = ScenarioExamples.CODE;
	private static final String THIS_SCENARIO = "$[?(@.code == '" + CODE + "')]";
	private static final LocalDate T = LocalDate.of(2026, 5, 1);

	@Autowired
	private MockMvc mvc;

	@Autowired
	private ScenarioRepository scenarioRepository;

	@Autowired
	private CveRepository cveRepository;

	@Autowired
	private FindingRepository findingRepository;

	@Autowired
	private EpssScoreRepository epssRepository;

	@Autowired
	private KevEntryRepository kevRepository;

	@Autowired
	private EntityManager entityManager;

	private Scenario scenario;

	@BeforeEach
	void saveTheExample() {
		scenario = scenarioRepository.saveAndFlush(ScenarioExamples.layered());
		// A in Apache; B in the firmware, so it reaches both services; C without CVSS in Ubuntu; D after T
		Cve a = save("A", "9.8", "2024-07-01", "0.02", "C04");
		save("B", "7.5", "2025-01-15", "0.40", "C02");
		Cve c = save("C", null, "2025-03-01", null, "C03");
		save("D", "9.8", "2026-06-01", "0.30", "C04");
		// A month after T the EPSS of A goes up; on day T it was 0.02
		epssRepository.saveAndFlush(new EpssScore(a.getId(), T.plusMonths(1), new BigDecimal("0.90"),
				new BigDecimal("0.99"), "v2025.03.14"));
		kevRepository.saveAndFlush(new KevEntry("CVE-2099-100B", LocalDate.of(2025, 9, 1), "Dell", "PowerEdge firmware",
				"Invented for the tests", LocalDate.of(2025, 9, 22), "Unknown"));
		// Only NVD says C is in KEV, and since after T
		c.setCisaExploitAdd(LocalDate.of(2026, 6, 15));
		cveRepository.saveAndFlush(c);
		// Read everything back from the database, as outside the tests (lazy proxies included)
		entityManager.flush();
		entityManager.clear();
	}

	@Test
	void theCataloguesSayHowMuchTheyHold() throws Exception {
		mvc.perform(get("/api/scenarios"))
				.andExpect(status().isOk())
				.andExpect(jsonPath(THIS_SCENARIO + ".referenceDate").value(contains("2026-05-01")))
				.andExpect(jsonPath(THIS_SCENARIO + ".services").value(contains(2)))
				.andExpect(jsonPath(THIS_SCENARIO + ".components").value(contains(5)))
				.andExpect(jsonPath(THIS_SCENARIO + ".cves").value(contains(4)))
				.andExpect(jsonPath(THIS_SCENARIO + ".findings").value(contains(4)));
	}

	/** Activos: each component with its device, the services above it and its CVEs before T. */
	@Test
	void eachComponentWithItsDeviceServicesAndCves() throws Exception {
		mvc.perform(get("/api/scenarios/{s}/inventory", CODE))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$[*].code").value(contains("C01", "C02", "C03", "C04", "C05")))
				.andExpect(jsonPath("$[1].type").value("OS_FIRMWARE"))
				.andExpect(jsonPath("$[1].vendor").value("dell"))
				.andExpect(jsonPath("$[1].runsOn").value("C01"))
				.andExpect(jsonPath("$[1].device").value("C01"))
				.andExpect(jsonPath("$[1].services").value(contains("S01", "S02")))
				.andExpect(jsonPath("$[1].cves").value(1))
				.andExpect(jsonPath("$[1].kevAtT").value(1))
				.andExpect(jsonPath("$[0].runsOn").doesNotExist())
				.andExpect(jsonPath("$[0].device").value("C01"))
				// D was published after T, so Apache only has A
				.andExpect(jsonPath("$[3].services").value(contains("S01")))
				.andExpect(jsonPath("$[3].webApplication").value(true))
				.andExpect(jsonPath("$[3].cves").value(1))
				.andExpect(jsonPath("$[3].maxCvss").value(9.8))
				// C has no CVSS and entered KEV after T
				.andExpect(jsonPath("$[2].cves").value(1))
				.andExpect(jsonPath("$[2].maxCvss").doesNotExist())
				.andExpect(jsonPath("$[2].kevAtT").value(0));
	}

	/** Vulnerabilidades: the CVEs before T with their data on day T, all of them or those of one component. */
	@Test
	void theCvesWithTheirDataOnDayT() throws Exception {
		mvc.perform(get("/api/scenarios/{s}/cves", CODE))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$[*].cve").value(contains("CVE-2099-100A", "CVE-2099-100B", "CVE-2099-100C")))
				.andExpect(jsonPath("$[0].epss").value(0.02))
				.andExpect(jsonPath("$[0].epssDate").value("2026-05-01"))
				.andExpect(jsonPath("$[0].cvssSource").value("nvd@nist.gov"))
				.andExpect(jsonPath("$[1].services").value(contains("S01", "S02")))
				.andExpect(jsonPath("$[1].inKevSince").value("2025-09-01"))
				.andExpect(jsonPath("$[1].kevAtT").value(true))
				.andExpect(jsonPath("$[2].inKevSince").value("2026-06-15"))
				.andExpect(jsonPath("$[2].kevAtT").value(false))
				.andExpect(jsonPath("$[2].epss").doesNotExist());
		mvc.perform(get("/api/scenarios/{s}/cves", CODE).param("component", "C02"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$[*].cve").value(contains("CVE-2099-100B")));
	}

	/** Acceptance criterion: the chain device -> layer -> CPE -> CVE, with the source and date of each datum. */
	@Test
	void theDetailOfACveShowsItsChainAndWhereEachDatumComesFrom() throws Exception {
		mvc.perform(get("/api/scenarios/{s}/cves/{cve}", CODE, "CVE-2099-100A"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.referenceDate").value("2026-05-01"))
				.andExpect(jsonPath("$.cvss.score").value(9.8))
				.andExpect(jsonPath("$.cvss.version").value("3.1"))
				.andExpect(jsonPath("$.cvss.source").value("nvd@nist.gov"))
				// The EPSS of day T, not the later one
				.andExpect(jsonPath("$.epss.score").value(0.02))
				.andExpect(jsonPath("$.epss.date").value("2026-05-01"))
				.andExpect(jsonPath("$.epss.modelVersion").value("v2025.03.14"))
				.andExpect(jsonPath("$.kev").doesNotExist())
				.andExpect(jsonPath("$.chains.length()").value(1))
				.andExpect(jsonPath("$.chains[0].found").value("C04"))
				.andExpect(jsonPath("$.chains[0].layers[*].code").value(contains("C01", "C02", "C03", "C04")))
				.andExpect(jsonPath("$.chains[0].layers[3].cpe").value("cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*"))
				.andExpect(jsonPath("$.chains[0].services").value(contains("S01")));
		mvc.perform(get("/api/scenarios/{s}/cves/{cve}", CODE, "CVE-2099-100B"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.kev.source").value("CISA KEV"))
				.andExpect(jsonPath("$.kev.dateAdded").value("2025-09-01"))
				.andExpect(jsonPath("$.kev.atT").value(true))
				.andExpect(jsonPath("$.chains[0].layers[*].code").value(contains("C01", "C02")))
				.andExpect(jsonPath("$.chains[0].services").value(contains("S01", "S02")));
		mvc.perform(get("/api/scenarios/{s}/cves/{cve}", CODE, "CVE-2099-100C"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.kev.source").value("NVD"))
				.andExpect(jsonPath("$.kev.atT").value(false))
				.andExpect(jsonPath("$.cvss.score").doesNotExist());
	}

	@Test
	void anUnknownScenarioOrCveIsNotFound() throws Exception {
		mvc.perform(get("/api/scenarios/{s}/inventory", "no-such-scenario")).andExpect(status().isNotFound());
		mvc.perform(get("/api/scenarios/{s}/cves", "no-such-scenario")).andExpect(status().isNotFound());
		mvc.perform(get("/api/scenarios/{s}/cves/{cve}", CODE, "CVE-2099-9999")).andExpect(status().isNotFound());
	}

	/** Saves CVE-2099-100{letter}, its EPSS on day T if given and a finding in the component. */
	private Cve save(String letter, String cvss, String published, String epss, String componentCode) {
		Cve cve = new Cve("CVE-2099-100" + letter, LocalDate.parse(published).atStartOfDay().toInstant(ZoneOffset.UTC));
		if (cvss != null) {
			cve.setCvss(new BigDecimal(cvss), "3.1", null, "nvd@nist.gov");
		}
		cveRepository.saveAndFlush(cve);
		if (epss != null) {
			epssRepository.saveAndFlush(new EpssScore(cve.getId(), T, new BigDecimal(epss), new BigDecimal("0.5"),
					"v2025.03.14"));
		}
		Component component = scenario.getComponents().stream().filter(x -> x.getCode().equals(componentCode))
				.findFirst().orElseThrow();
		findingRepository.saveAndFlush(new Finding(component, cve));
		return cve;
	}

}
