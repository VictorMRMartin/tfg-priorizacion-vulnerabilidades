package es.uclm.tfg.priorizacion.web;

import static org.hamcrest.Matchers.closeTo;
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
 * S2-2: GET /api/dashboard on the example scenario of RankingControllerTest (T = 1 May 2026, the invented CVEs A to
 * F published before T). Its six orders, checked there, are:
 *
 * <pre>
 *        1  2  3  4  5  6
 *   S1   B  A  C  E  D  (F without data)
 *   S2   D  C  B  E  A  (F)
 *   S3   C  E  B  D  A  (F)
 *   S4   C  D  E  B  A  (F)
 *   S5   C  B  A  D  E  (F)
 *   S6   D  C  E  B  F  A
 * </pre>
 *
 * So, by hand, with 1/61 = 0.0163934, 1/62 = 0.0161290, 1/63 = 0.0158730, 1/64 = 0.015625, 1/65 = 0.0153846 and
 * 1/66 = 0.0151515:
 *
 * <pre>
 *   C = 1/63 + 1/62 + 1/61 + 1/61 + 1/61 + 1/62 = 0.0973114
 *   D = 1/65 + 1/61 + 1/64 + 1/62 + 1/64 + 1/61 = 0.0955505
 *   B = 1/61 + 1/63 + 1/63 + 1/64 + 1/62 + 1/64 = 0.0955185
 *   E = 1/64 + 1/64 + 1/62 + 1/63 + 1/65 + 1/63 = 0.0945097
 *   A = 1/62 + 1/65 + 1/65 + 1/65 + 1/63 + 1/66 = 0.0933074
 *   F = 1/65 (only S6 scores it)                 = 0.0153846
 * </pre>
 *
 * Runs against the local PostgreSQL; each test is rolled back at the end.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Transactional
class DashboardControllerTest {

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
		kevRepository.saveAndFlush(new KevEntry("CVE-2099-000C", LocalDate.of(2025, 9, 1), "OpenBSD", "OpenSSH",
				"Invented for the tests", LocalDate.of(2025, 9, 22), "Unknown"));
		entityManager.flush();
		entityManager.clear();
	}

	/** Acceptance criterion: the six orders combined by RRF, checked against the sums worked out by hand above. */
	@Test
	void theCombinedOrderIsTheSumWorkedOutByHand() throws Exception {
		mvc.perform(get("/api/dashboard").param("scenario", CODE))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.referenceDate").value("2026-05-01"))
				.andExpect(jsonPath("$.combined[*].cve").value(contains("CVE-2099-000C", "CVE-2099-000D",
						"CVE-2099-000B", "CVE-2099-000E", "CVE-2099-000A", "CVE-2099-000F")))
				.andExpect(jsonPath("$.combined[*].position").value(contains(1, 2, 3, 4, 5, 6)))
				.andExpect(jsonPath("$.combined[0].score", closeTo(0.0973114, 1e-6), Double.class))
				.andExpect(jsonPath("$.combined[1].score", closeTo(0.0955505, 1e-6), Double.class))
				.andExpect(jsonPath("$.combined[2].score", closeTo(0.0955185, 1e-6), Double.class))
				.andExpect(jsonPath("$.combined[3].score", closeTo(0.0945097, 1e-6), Double.class))
				.andExpect(jsonPath("$.combined[4].score", closeTo(0.0933074, 1e-6), Double.class))
				.andExpect(jsonPath("$.combined[5].score", closeTo(0.0153846, 1e-6), Double.class));
	}

	/** Acceptance criterion: in how many top 10s each CVE is, and its place in each strategy. */
	@Test
	void eachCombinedCveSaysInHowManyTopsItIsAndWhere() throws Exception {
		mvc.perform(get("/api/dashboard").param("scenario", CODE))
				.andExpect(status().isOk())
				// Six CVEs only: each one is in every top 10 that scores it; F only in S6's
				.andExpect(jsonPath("$.combined[*].inTop").value(contains(6, 6, 6, 6, 6, 1)))
				.andExpect(jsonPath("$.combined[0].positions.S1").value(3))
				.andExpect(jsonPath("$.combined[0].positions.S3").value(1))
				.andExpect(jsonPath("$.combined[0].positions.S6").value(2))
				.andExpect(jsonPath("$.combined[0].inKevSince").value("2025-09-01"))
				.andExpect(jsonPath("$.combined[5].positions.S6").value(5))
				.andExpect(jsonPath("$.combined[5].positions.S1").doesNotExist());
	}

	/** Acceptance criterion: the first CVEs of S1 to S6 in columns, without the ones a strategy cannot score. */
	@Test
	void eachStrategyHasItsColumn() throws Exception {
		mvc.perform(get("/api/dashboard").param("scenario", CODE))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.columns[*].strategy").value(contains("S1", "S2", "S3", "S4", "S5", "S6")))
				.andExpect(jsonPath("$.columns[2].strategyName").value("riesgo MARISMA"))
				.andExpect(jsonPath("$.columns[0].cves[*].cve").value(contains("CVE-2099-000B", "CVE-2099-000A",
						"CVE-2099-000C", "CVE-2099-000E", "CVE-2099-000D")))
				.andExpect(jsonPath("$.columns[5].cves.length()").value(6))
				.andExpect(jsonPath("$.columns[4].cves[0].label").value("3 días y triaje forense"))
				.andExpect(jsonPath("$.columns[2].cves[0].level").value(10));
	}

	/**
	 * Acceptance criterion: the indicators. C is the only one in KEV on day T, the only one at level 10 (400.2) and
	 * the only one with the deadline "3 días y triaje forense". No other one goes above level 9: their EPSS is 0.50 at
	 * most (D), so their risk is 100 × 5 × 0.50 × 1 = 250 at most, level 9.
	 */
	@Test
	void theIndicatorsCountKevTheTargetLevelAndTheShortestDeadline() throws Exception {
		mvc.perform(get("/api/dashboard").param("scenario", CODE).param("targetLevel", "9"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.targetLevel").value(9))
				.andExpect(jsonPath("$.indicators.cves").value(6))
				.andExpect(jsonPath("$.indicators.inKev").value(1))
				.andExpect(jsonPath("$.indicators.aboveTarget").value(1))
				.andExpect(jsonPath("$.indicators.shortestDeadline").value("3 días y triaje forense"))
				.andExpect(jsonPath("$.indicators.withShortestDeadline").value(1));
		mvc.perform(get("/api/dashboard").param("scenario", CODE).param("targetLevel", "10"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.indicators.aboveTarget").value(0));
	}

	/** On a day before C entered KEV (1 September 2025) no CVE is in KEV, and the shortest deadline is longer. */
	@Test
	void onAnEarlierDayKevDoesNotCountYet() throws Exception {
		mvc.perform(get("/api/dashboard").param("scenario", CODE).param("date", "2025-08-01"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.referenceDate").value("2025-08-01"))
				.andExpect(jsonPath("$.indicators.inKev").value(0))
				.andExpect(jsonPath("$.indicators.shortestDeadline").value("3 días"));
	}

	@Test
	void aTargetLevelOutsideOneToTenIsABadRequest() throws Exception {
		mvc.perform(get("/api/dashboard").param("scenario", CODE).param("targetLevel", "0"))
				.andExpect(status().isBadRequest());
		mvc.perform(get("/api/dashboard").param("scenario", CODE).param("targetLevel", "11"))
				.andExpect(status().isBadRequest());
	}

	@Test
	void anUnknownScenarioIsNotFound() throws Exception {
		mvc.perform(get("/api/dashboard").param("scenario", "no-such-scenario"))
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
