package es.uclm.tfg.priorizacion.web;

import static org.hamcrest.Matchers.closeTo;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.not;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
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
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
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
 * S3-2: marking a CVE as resolved and opening it again, on the example of DashboardControllerTest (T = 1 May 2026,
 * the invented CVEs A to F published before T and G after it). C is the first one of the six orders combined and the
 * only one in KEV. Without it the orders are:
 *
 * <pre>
 *        1  2  3  4  5
 *   S1   B  A  E  D  (F without data)
 *   S2   D  B  E  A  (F)
 *   S3   E  B  D  A  (F)
 *   S4   D  E  B  A  (F)
 *   S5   B  A  D  E  (F)
 *   S6   D  E  B  F  A
 * </pre>
 *
 * So, by hand, B goes ahead of D, which was ahead of it with C still pending:
 *
 * <pre>
 *   B = 1/61 + 1/62 + 1/62 + 1/63 + 1/61 + 1/63 = 0.0967908
 *   D = 1/64 + 1/61 + 1/63 + 1/61 + 1/63 + 1/61 = 0.0965512
 *   E = 1/63 + 1/63 + 1/61 + 1/62 + 1/64 + 1/62 = 0.0960224
 *   A = 1/62 + 1/64 + 1/64 + 1/64 + 1/62 + 1/65 = 0.0945176
 *   F = 1/64 (only S6 scores it)                 = 0.0156250
 * </pre>
 *
 * Runs against the local PostgreSQL; each test is rolled back at the end.
 */
@SpringBootTest
@AutoConfigureMockMvc
@Transactional
class ResolutionControllerTest {

	private static final String CODE = ScenarioExamples.CODE;
	private static final LocalDate T = LocalDate.of(2026, 5, 1);
	private static final String B = "CVE-2099-000B";
	private static final String C = "CVE-2099-000C";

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
		kevRepository.saveAndFlush(new KevEntry(C, LocalDate.of(2025, 9, 1), "OpenBSD", "OpenSSH",
				"Invented for the tests", LocalDate.of(2025, 9, 22), "Unknown"));
		entityManager.flush();
		entityManager.clear();
	}

	/** Acceptance criterion: how many are resolved of the total, which is the CVEs before T. */
	@Test
	void atFirstNothingIsResolved() throws Exception {
		mvc.perform(get("/api/scenarios/{s}/resolutions", CODE))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.scenario").value(CODE))
				.andExpect(jsonPath("$.total").value(6))
				.andExpect(jsonPath("$.resolved").value(empty()))
				.andExpect(jsonPath("$.changes").value(empty()));
	}

	/** Acceptance criterion: the six strategies, the combined order and the indicators, with the pending ones only. */
	@Test
	void resolvingACveWorksEverythingOutAgainWithoutIt() throws Exception {
		change(C, true).andExpect(status().isOk())
				.andExpect(jsonPath("$.total").value(6))
				.andExpect(jsonPath("$.resolved").value(contains(C)));

		mvc.perform(get("/api/dashboard").param("scenario", CODE).param("targetLevel", "9"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.columns[0].cves[*].cve").value(contains(cves("BAED"))))
				.andExpect(jsonPath("$.columns[1].cves[*].cve").value(contains(cves("DBEA"))))
				.andExpect(jsonPath("$.columns[2].cves[*].cve").value(contains(cves("EBDA"))))
				.andExpect(jsonPath("$.columns[3].cves[*].cve").value(contains(cves("DEBA"))))
				.andExpect(jsonPath("$.columns[4].cves[*].cve").value(contains(cves("BADE"))))
				.andExpect(jsonPath("$.columns[5].cves[*].cve").value(contains(cves("DEBFA"))))
				.andExpect(jsonPath("$.combined[*].cve").value(contains(cves("BDEAF"))))
				.andExpect(jsonPath("$.combined[*].position").value(contains(1, 2, 3, 4, 5)))
				.andExpect(jsonPath("$.combined[0].score", closeTo(0.0967908, 1e-6), Double.class))
				.andExpect(jsonPath("$.combined[1].score", closeTo(0.0965512, 1e-6), Double.class))
				.andExpect(jsonPath("$.indicators.cves").value(5))
				.andExpect(jsonPath("$.indicators.inKev").value(0))
				.andExpect(jsonPath("$.indicators.aboveTarget").value(0))
				.andExpect(jsonPath("$.indicators.shortestDeadline").value("3 días"));
		mvc.perform(get("/api/ranking").param("scenario", CODE).param("strategy", "S3"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.cves.length()").value(5))
				.andExpect(jsonPath("$.cves[*].cve").value(not(hasItem(C))));
	}

	/** Acceptance criterion: opened again, it goes back to its place. */
	@Test
	void openingItAgainPutsItBackInItsPlace() throws Exception {
		change(C, true).andExpect(status().isOk());
		change(C, false).andExpect(status().isOk()).andExpect(jsonPath("$.resolved").value(empty()));

		mvc.perform(get("/api/dashboard").param("scenario", CODE).param("targetLevel", "9"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.combined[*].cve").value(contains(cves("CDBEAF"))))
				.andExpect(jsonPath("$.indicators.cves").value(6))
				.andExpect(jsonPath("$.indicators.inKev").value(1))
				.andExpect(jsonPath("$.indicators.aboveTarget").value(1));
	}

	/** Acceptance criterion: each change with its date and time, the latest first, and how many were resolved then. */
	@Test
	void theHistoryKeepsEveryChange() throws Exception {
		change(C, true).andExpect(status().isOk());
		change(B, true).andExpect(status().isOk());
		change(C, false).andExpect(status().isOk());

		mvc.perform(get("/api/scenarios/{s}/resolutions", CODE))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.resolved").value(contains(B)))
				.andExpect(jsonPath("$.changes[*].cve").value(contains(C, B, C)))
				.andExpect(jsonPath("$.changes[*].resolved").value(contains(false, true, true)))
				.andExpect(jsonPath("$.changes[*].resolvedAfter").value(contains(1, 2, 1)))
				.andExpect(jsonPath("$.changes[0].at").isNotEmpty());
	}

	/** A second click changes nothing, so it leaves no trace. */
	@Test
	void resolvingItTwiceIsOneChange() throws Exception {
		change(C, true).andExpect(status().isOk());
		change(C, true).andExpect(status().isOk()).andExpect(jsonPath("$.changes.length()").value(1));
	}

	/**
	 * A resolved CVE is no longer open: Activos does not count it and the calculated 8.8 of its service goes up. S02
	 * has four layers, with a CVE of 7.0 or more in Ubuntu (C03) and OpenSSH (C05); without C, only in Ubuntu.
	 */
	@Test
	void aResolvedCveIsNoLongerOpenInItsComponent() throws Exception {
		mvc.perform(get("/api/scenarios/{s}/controls", CODE))
				.andExpect(jsonPath("$[1].controls[0].calculated").value(50));
		change(C, true).andExpect(status().isOk());

		mvc.perform(get("/api/scenarios/{s}/controls", CODE))
				.andExpect(jsonPath("$[1].controls[0].calculated").value(75));
		mvc.perform(get("/api/scenarios/{s}/inventory", CODE))
				.andExpect(jsonPath("$[4].code").value("C05"))
				.andExpect(jsonPath("$[4].cves").value(0))
				.andExpect(jsonPath("$[4].kevAtT").value(0));
	}

	/** G was published after T, so for this catalogue it does not exist yet. */
	@Test
	void anUnknownScenarioOrCveIsNotFound() throws Exception {
		change("CVE-2099-9999", true).andExpect(status().isNotFound());
		change("CVE-2099-000G", true).andExpect(status().isNotFound());
		mvc.perform(get("/api/scenarios/{s}/resolutions", "no-such-scenario")).andExpect(status().isNotFound());
	}

	@Test
	void theStateMustBeGiven() throws Exception {
		mvc.perform(put("/api/scenarios/{s}/cves/{cve}/resolution", CODE, C)
				.contentType(MediaType.APPLICATION_JSON).content("{}"))
				.andExpect(status().isBadRequest());
	}

	private ResultActions change(String cve, boolean resolved) throws Exception {
		return mvc.perform(put("/api/scenarios/{s}/cves/{cve}/resolution", CODE, cve)
				.contentType(MediaType.APPLICATION_JSON).content("{\"resolved\": " + resolved + "}"));
	}

	/** "BA" -> CVE-2099-000B, CVE-2099-000A */
	private static String[] cves(String letters) {
		return letters.chars().mapToObj(letter -> "CVE-2099-000" + (char) letter).toArray(String[]::new);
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
