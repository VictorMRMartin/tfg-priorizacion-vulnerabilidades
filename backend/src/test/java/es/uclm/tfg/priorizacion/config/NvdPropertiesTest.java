package es.uclm.tfg.priorizacion.config;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;

import org.junit.jupiter.api.Test;

/** The pause between NVD requests depends on whether an API key is set. */
class NvdPropertiesTest {

	private static final String BASE_URL = "https://services.nvd.nist.gov/rest/json";
	private static final Duration WITHOUT_KEY = Duration.ofSeconds(6);
	private static final Duration WITH_KEY = Duration.ofSeconds(2);

	@Test
	void withoutKeyWaitsTheLongDelay() {
		AppProperties.Nvd nvd = new AppProperties.Nvd(BASE_URL, "", WITHOUT_KEY, WITH_KEY, null);

		assertThat(nvd.hasApiKey()).isFalse();
		assertThat(nvd.requestDelay()).isEqualTo(WITHOUT_KEY);
	}

	@Test
	void blankOrMissingKeyCountsAsNoKey() {
		assertThat(new AppProperties.Nvd(BASE_URL, "   ", WITHOUT_KEY, WITH_KEY, null).hasApiKey()).isFalse();
		assertThat(new AppProperties.Nvd(BASE_URL, null, WITHOUT_KEY, WITH_KEY, null).hasApiKey()).isFalse();
	}

	@Test
	void withKeyWaitsTheShortDelay() {
		AppProperties.Nvd nvd = new AppProperties.Nvd(BASE_URL, "test-key", WITHOUT_KEY, WITH_KEY, null);

		assertThat(nvd.hasApiKey()).isTrue();
		assertThat(nvd.requestDelay()).isEqualTo(WITH_KEY);
	}

}
