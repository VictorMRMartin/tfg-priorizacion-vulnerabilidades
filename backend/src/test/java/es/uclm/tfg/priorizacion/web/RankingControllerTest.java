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

import es.uclm.tfg.priorizacion.control.ControlCoverageRepository;
import es.uclm.tfg.priorizacion.control.ControlExamples;
import es.uclm.tfg.priorizacion.scenario.Component;
import es.uclm.tfg.priorizacion.scenario.Scenario;
import es.uclm.tfg.priorizacion.scenario.ScenarioExamples;
import es.uclm.tfg.priorizacion.scenario.ScenarioRepository;
import es.uclm.tfg.priorizacion.vulnerability.AttackVector;
import es.uclm.tfg.priorizacion.vulnerability.Cve;
import es.uclm.tfg.priorizacion.vulnerability.CveRepository;
import es.uclm.tfg.priorizacion.vulnerability.CvssImpact;
import es.uclm.tfg.priorizacion.vulnerability.EpssScore;
import es.uclm.tfg.priorizacion.vulnerability.EpssScoreRepository;
import es.uclm.tfg.priorizacion.vulnerability.Finding;
import es.uclm.tfg.priorizacion.vulnerability.FindingRepository;
import es.uclm.tfg.priorizacion.vulnerability.KevEntry;
import es.uclm.tfg.priorizacion.vulnerability.KevEntryRepository;
import jakarta.persistence.EntityManager;

/**
 * S1-9 acceptance: GET /api/ranking with the strategy and its parameters, on the example scenario of
 * notas/s1-9-s1-14-preparacion-tdd.md saved in the database (T = 1 May 2026, the seven invented CVEs A to G).
 * Runs against the local PostgreSQL; each test is rolled back at the end.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Transactional
class RankingControllerTest {

	private static final String CODE = ScenarioExamples.CODE;
	private static final LocalDate T = LocalDate.of(2026, 5, 1);

	@Autowired
	private MockMvc mvc;

	@Autowired
	private ScenarioRepository scenarioRepository;

	@Autowired
	private ControlCoverageRepository coverageRepository;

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
		ControlExamples.declareWeb(scenario.getServices().getFirst(), coverageRepository);
		save("A", "9.8", CvssImpact.HIGH, CvssImpact.HIGH, CvssImpact.HIGH, "2024-07-01", "0.02", "C04");
		save("B", "9.8", CvssImpact.HIGH, CvssImpact.HIGH, CvssImpact.HIGH, "2025-01-15", "0.10", "C03");
		save("C", "8.1", CvssImpact.HIGH, CvssImpact.HIGH, CvssImpact.HIGH, "2024-07-01", "0.40", "C05");
		save("D", "7.5", CvssImpact.NONE, CvssImpact.NONE, CvssImpact.HIGH, "2023-10-10", "0.50", "C04");
		save("E", "7.5", CvssImpact.NONE, CvssImpact.NONE, CvssImpact.HIGH, "2024-02-01", "0.10", "C03");
		save("F", null, null, null, null, "2025-03-01", "0.05", "C02");
		save("G", "9.8", CvssImpact.HIGH, CvssImpact.HIGH, CvssImpact.HIGH, "2026-06-01", "0.30", "C04");
		// A month after T the EPSS of E goes up; on day T it was 0.10
		epssRepository.saveAndFlush(new EpssScore("CVE-2099-000E", T.plusMonths(1), new BigDecimal("0.90"),
				new BigDecimal("0.99"), "v2025.03.14"));
		kevRepository.saveAndFlush(new KevEntry("CVE-2099-000C", LocalDate.of(2025, 9, 1), "OpenBSD", "OpenSSH",
				"Invented for the tests", LocalDate.of(2025, 9, 22), "Unknown"));
		// Forget the saved objects, so the API reads everything back from the database as it does outside the tests
		// (a component then comes once as a lazy proxy and once as itself)
		entityManager.flush();
		entityManager.clear();
	}

	/** Acceptance criterion: the strategy is a parameter and the CVEs come back in its order. */
	@Test
	void s3PutsTheCveInKevFirst() throws Exception {
		mvc.perform(get("/api/ranking").param("scenario", CODE).param("strategy", "S3"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.strategy").value("S3"))
				.andExpect(jsonPath("$.strategyName").value("riesgo MARISMA"))
				.andExpect(jsonPath("$.referenceDate").value("2026-05-01"))
				// G was published after T
				.andExpect(jsonPath("$.cves.length()").value(6))
				.andExpect(jsonPath("$.cves[*].cve").value(contains("CVE-2099-000C",
						"CVE-2099-000E", "CVE-2099-000B", "CVE-2099-000D", "CVE-2099-000A", "CVE-2099-000F")))
				.andExpect(jsonPath("$.cves[0].score").value(400.2))
				.andExpect(jsonPath("$.cves[0].inKevSince").value("2025-09-01"))
				.andExpect(jsonPath("$.cves[1].epss").value(0.1))
				.andExpect(jsonPath("$.cves[2].services").value(contains("S01", "S02")))
				.andExpect(jsonPath("$.cves[5].noData").value(true))
				.andExpect(jsonPath("$.cves[5].score").doesNotExist());
	}

	@Test
	void s1AndS2OrderTheSameCvesDifferently() throws Exception {
		mvc.perform(get("/api/ranking").param("scenario", CODE).param("strategy", "S1"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.cves[*].cve").value(contains("CVE-2099-000B",
						"CVE-2099-000A", "CVE-2099-000C", "CVE-2099-000E", "CVE-2099-000D", "CVE-2099-000F")));
		mvc.perform(get("/api/ranking").param("scenario", CODE).param("strategy", "s2"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.strategyName").value("CVSS × EPSS"))
				.andExpect(jsonPath("$.cves[0].cve").value("CVE-2099-000D"))
				.andExpect(jsonPath("$.cves[0].score").value(3.75));
	}

	/** S1-14: S6 orders by the EPSS alone, so F, without CVSS, still gets a place by its EPSS of 0.05. */
	@Test
	void s6OrdersByTheEpssAlone() throws Exception {
		mvc.perform(get("/api/ranking").param("scenario", CODE).param("strategy", "S6"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.strategy").value("S6"))
				.andExpect(jsonPath("$.strategyName").value("solo EPSS"))
				.andExpect(jsonPath("$.cves[*].cve").value(contains("CVE-2099-000D",
						"CVE-2099-000C", "CVE-2099-000E", "CVE-2099-000B", "CVE-2099-000F", "CVE-2099-000A")))
				.andExpect(jsonPath("$.cves[0].score").value(0.5))
				.andExpect(jsonPath("$.cves[4].noData").value(false))
				.andExpect(jsonPath("$.cves[0].level").doesNotExist())
				.andExpect(jsonPath("$.cves[0].label").doesNotExist())
				.andExpect(jsonPath("$.cves[0].approximated").value(false));
	}

	/**
	 * S1-11: S4 gives CISA's action as the label and marks the CVEs whose points were approximated (all of them here).
	 * F, without CVSS or points, has no data, no label and no mark.
	 */
	@Test
	void s4GivesCisasActionAndMarksTheApproximation() throws Exception {
		mvc.perform(get("/api/ranking").param("scenario", CODE).param("strategy", "S4"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.strategy").value("S4"))
				.andExpect(jsonPath("$.strategyName").value("SSVC"))
				.andExpect(jsonPath("$.cves[*].cve").value(contains("CVE-2099-000C",
						"CVE-2099-000D", "CVE-2099-000E", "CVE-2099-000B", "CVE-2099-000A", "CVE-2099-000F")))
				.andExpect(jsonPath("$.cves[0].label").value("Act"))
				.andExpect(jsonPath("$.cves[0].approximated").value(true))
				.andExpect(jsonPath("$.cves[1].label").value("Attend"))
				.andExpect(jsonPath("$.cves[5].noData").value(true))
				.andExpect(jsonPath("$.cves[5].label").doesNotExist())
				.andExpect(jsonPath("$.cves[5].approximated").value(false));
	}

	/** S1-13: S5 gives the deadline of BOD 26-04 as the label; both services are in the DMZ, so all are exposed. */
	@Test
	void s5GivesTheDeadlineOfBod2604() throws Exception {
		mvc.perform(get("/api/ranking").param("scenario", CODE).param("strategy", "S5"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.strategy").value("S5"))
				.andExpect(jsonPath("$.strategyName").value("BOD 26-04"))
				.andExpect(jsonPath("$.cves[*].cve").value(contains("CVE-2099-000C",
						"CVE-2099-000B", "CVE-2099-000A", "CVE-2099-000D", "CVE-2099-000E", "CVE-2099-000F")))
				.andExpect(jsonPath("$.cves[0].label").value("3 días y triaje forense"))
				.andExpect(jsonPath("$.cves[1].label").value("3 días"))
				.andExpect(jsonPath("$.cves[3].label").value("14 días"))
				.andExpect(jsonPath("$.cves[0].approximated").value(true));
	}

	/** Acceptance criterion: the parameters of the strategy. With the pure risk, D goes up to second. */
	@Test
	void theParametersOfS3ChangeTheOrder() throws Exception {
		mvc.perform(get("/api/ranking").param("scenario", CODE).param("strategy", "S3").param("risk", "PURE"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.cves[1].cve").value("CVE-2099-000D"))
				.andExpect(jsonPath("$.cves[1].score").value(200.6));
		// Both services are in the DMZ: with its factor at 0.5 every risk halves, and C, still first, gets 200.6
		mvc.perform(get("/api/ranking").param("scenario", CODE).param("strategy", "S3").param("exposureDmz", "0.5"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.cves[0].cve").value("CVE-2099-000C"))
				.andExpect(jsonPath("$.cves[0].score").value(200.6));
	}

	/** RF-15: no EPSS was loaded on 10 May, so each CVE keeps the one of 1 May; E's later rise does not count. */
	@Test
	void onADayWithoutEpssTheLastOneBeforeItCounts() throws Exception {
		mvc.perform(get("/api/ranking").param("scenario", CODE).param("strategy", "S2").param("date", "2026-05-10"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.referenceDate").value("2026-05-10"))
				.andExpect(jsonPath("$.cves[0].cve").value("CVE-2099-000D"))
				.andExpect(jsonPath("$.cves[0].score").value(3.75))
				.andExpect(jsonPath("$.cves[?(@.cve == 'CVE-2099-000E')].epss").value(contains(0.1)));
	}

	/** S1-10, target level: with S3 each CVE carries its MARISMA level; C, at 400.2, is at the top one. */
	@Test
	void s3GivesTheMarismaLevelOfEachCve() throws Exception {
		mvc.perform(get("/api/ranking").param("scenario", CODE).param("strategy", "S3"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.cves[0].level").value(10))
				.andExpect(jsonPath("$.cves[5].level").doesNotExist());
		mvc.perform(get("/api/ranking").param("scenario", CODE).param("strategy", "S1"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.cves[0].level").doesNotExist());
	}

	@Test
	void anUnknownStrategyOrAWrongParameterIsABadRequest() throws Exception {
		mvc.perform(get("/api/ranking").param("scenario", CODE).param("strategy", "S9"))
				.andExpect(status().isBadRequest());
		mvc.perform(get("/api/ranking").param("scenario", CODE).param("strategy", "S3").param("aggregation", "SUM"))
				.andExpect(status().isBadRequest());
		mvc.perform(get("/api/ranking").param("scenario", CODE).param("strategy", "S3").param("exposureLan", "2"))
				.andExpect(status().isBadRequest());
	}

	@Test
	void anUnknownScenarioIsNotFound() throws Exception {
		mvc.perform(get("/api/ranking").param("scenario", "no-such-scenario").param("strategy", "S1"))
				.andExpect(status().isNotFound());
	}

	/** Saves CVE-2099-000{letter} with its EPSS on day T and a finding in the component. */
	private void save(String letter, String cvss, CvssImpact c, CvssImpact i, CvssImpact a, String published,
			String epss, String componentCode) {
		Cve cve = new Cve("CVE-2099-000" + letter, LocalDate.parse(published).atStartOfDay().toInstant(ZoneOffset.UTC));
		if (cvss != null) {
			cve.setCvss(new BigDecimal(cvss), "3.1", null, "nvd@nist.gov");
			cve.setCvssMetrics(c, i, a, AttackVector.NETWORK, CvssImpact.NONE);
		}
		cveRepository.saveAndFlush(cve);
		epssRepository.saveAndFlush(new EpssScore(cve.getId(), T, new BigDecimal(epss), new BigDecimal("0.5"),
				"v2025.03.14"));
		Component component = scenario.getComponents().stream().filter(x -> x.getCode().equals(componentCode))
				.findFirst().orElseThrow();
		findingRepository.saveAndFlush(new Finding(component, cve));
	}

}
