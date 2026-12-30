package es.uclm.tfg.priorizacion.scenario.generator;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Path;
import java.time.LocalDate;
import java.util.Optional;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import tools.jackson.databind.json.JsonMapper;

/** S2-5: the tag patterns of the real catalogue, with tags as each project writes them. */
class FunctionCatalogTest {

	private static final FunctionCatalog CATALOG = new JsonMapper().readValue(
			Path.of("..", "scenarios", "catalogo-funciones.json").toFile(), FunctionCatalog.class);

	@ParameterizedTest
	@CsvSource({
			"dns, isc_bind, v9.18.30, 9.18.30",
			"dns, isc_bind, v9.9.9-P8, 9.9.9p8",
			"dhcp, isc_kea, Kea-2.6.1, 2.6.1",
			"dhcp, isc_dhcp, v4_4_3, 4.4.3",
			"dhcp, isc_dhcp, v4_4_2_p1, 4.4.2p1",
			"proxy, squid-cache_squid, SQUID_6_10, 6.10",
			"copias, bacula_bacula, Release-13.0.4, 13.0.4",
			"copias, samba_rsync, v3.4.1, 3.4.1",
			"directorio, openldap_openldap, OPENLDAP_REL_ENG_2_6_9, 2.6.9",
			"impresion, openprinting_cups, v2.4.12, 2.4.12",
			"ftp, proftpd_proftpd, v1.3.8d, 1.3.8d",
			"ftp, pureftpd_pure-ftpd, 1.0.52, 1.0.52"
	})
	void aStableReleaseIsReadFromItsTag(String function, String product, String tag, String version) {
		assertThat(release(function, product, tag)).get().extracting(ReleasedVersion::label).isEqualTo(version);
	}

	/** Betas, release candidates, development branches (odd in BIND and Kea, x.0 in Squid) and patched tags. */
	@ParameterizedTest
	@CsvSource({
			"dns, isc_bind, v9.21.3",
			"dns, isc_bind, v9.9.8rc1",
			"dhcp, isc_kea, Kea-2.7.5",
			"dhcp, isc_kea, Kea-2.0.2-doc",
			"dhcp, isc_dhcp, v4_4_3b1",
			"proxy, squid-cache_squid, SQUID_7_0_1",
			"copias, bacula_bacula, Beta-15.0.1",
			"copias, samba_rsync, v3.4.1-sec-patches2",
			"directorio, openldap_openldap, OPENLDAP_REL_ENG_2_5_3BETA",
			"impresion, openprinting_cups, v2.4rc1",
			"ftp, proftpd_proftpd, v1.3.10rc5",
			"ftp, pureftpd_pure-ftpd, 1.0.32.1-thr"
	})
	void aTagThatIsNotAStableReleaseIsSkipped(String function, String product, String tag) {
		assertThat(release(function, product, tag)).isEmpty();
	}

	@Test
	void onlyVsftpdHasNoRepository() {
		assertThat(CATALOG.functions()).flatExtracting(FunctionCatalog.Function::candidates)
				.filteredOn(candidate -> !candidate.hasRepo())
				.extracting(FunctionCatalog.Candidate::key).containsExactly("vsftpd_project_vsftpd");
	}

	/** S3-1: the editor of profiles shows the name, and a profile saves the key. */
	@Test
	void everyProductHasANameAndNoFunctionRepeatsAKey() {
		assertThat(CATALOG.functions()).allSatisfy(function -> {
			assertThat(function.candidates()).extracting(FunctionCatalog.Candidate::name).doesNotContainNull();
			assertThat(function.candidates()).extracting(FunctionCatalog.Candidate::key).doesNotHaveDuplicates();
		});
	}

	private static Optional<ReleasedVersion> release(String function, String product, String tag) {
		FunctionCatalog.Candidate candidate = CATALOG.function(function).candidates().stream()
				.filter(c -> c.key().equals(product)).findFirst().orElseThrow();
		return ReleasedVersion.fromTag(tag, LocalDate.of(2025, 1, 1), Pattern.compile(candidate.tagPattern()), "git:x");
	}

}
