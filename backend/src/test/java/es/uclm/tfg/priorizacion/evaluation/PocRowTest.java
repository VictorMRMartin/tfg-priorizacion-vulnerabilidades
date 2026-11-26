package es.uclm.tfg.priorizacion.evaluation;

import static org.assertj.core.api.Assertions.assertThat;

import java.math.BigDecimal;
import java.time.LocalDate;

import org.junit.jupiter.api.Test;

import es.uclm.tfg.priorizacion.scenario.Criticality;
import es.uclm.tfg.priorizacion.scenario.Exposure;

/** KEV at T / after T, and the CSV line of a row. */
class PocRowTest {

	private static final LocalDate T = LocalDate.of(2026, 5, 1);

	@Test
	void addedOnDayTCountsAsKnownAtT() {
		PocRow row = row(T);
		assertThat(row.kevAtT()).isTrue();
		assertThat(row.kevAfterT()).isFalse();
	}

	@Test
	void addedTheDayAfterTIsGroundTruth() {
		PocRow row = row(T.plusDays(1));
		assertThat(row.kevAtT()).isFalse();
		assertThat(row.kevAfterT()).isTrue();
	}

	@Test
	void notInKevIsNeither() {
		PocRow row = row(null);
		assertThat(row.kevAtT()).isFalse();
		assertThat(row.kevAfterT()).isFalse();
	}

	@Test
	void csvLineHasEmptyFieldsForMissingValuesAndQuotesCommas() {
		PocRow row = new PocRow("A01", "web, public", Exposure.DMZ, Criticality.HIGH, "CVE-2007-2768",
				LocalDate.of(2007, 5, 21), null, null, null, new BigDecimal("0.00043"), new BigDecimal("0.12"),
				null, T);

		assertThat(PocCsv.line(row))
				.isEqualTo("A01,\"web, public\",DMZ,HIGH,CVE-2007-2768,2007-05-21,,,,0.00043,0.12,,false,false");
	}

	private static PocRow row(LocalDate kevDateAdded) {
		return new PocRow("A01", "servidor-web", Exposure.DMZ, Criticality.HIGH, "CVE-2024-38475",
				LocalDate.of(2024, 7, 1), new BigDecimal("9.1"), "3.1", "NVD", new BigDecimal("0.93779"),
				new BigDecimal("0.99858"), kevDateAdded, T);
	}

}
