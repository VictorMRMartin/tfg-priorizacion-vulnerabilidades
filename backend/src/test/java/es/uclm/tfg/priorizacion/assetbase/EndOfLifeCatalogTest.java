package es.uclm.tfg.priorizacion.assetbase;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.LocalDate;
import java.util.List;

import org.junit.jupiter.api.Test;

import tools.jackson.databind.json.JsonMapper;

/** A cut of https://endoflife.date/api/v1/products/full (schema 1.2.0) with two products. */
class EndOfLifeCatalogTest {

	private static final String PRODUCTS = """
			{"schema_version": "1.2.0", "total": 2, "result": [
			  {"name": "postgresql", "label": "PostgreSQL", "category": "database",
			   "identifiers": [{"type": "purl", "id": "pkg:generic/postgresql"},
			                   {"type": "cpe", "id": "cpe:2.3:a:postgresql:postgresql"},
			                   {"type": "cpe", "id": "cpe:/a:postgresql:postgresql"}],
			   "releases": [
			     {"name": "17", "releaseDate": "2024-09-26", "eolFrom": "2029-11-08",
			      "latest": {"name": "17.7", "date": "2026-11-13"}},
			     {"name": "9.6", "releaseDate": "2016-09-29", "eolFrom": "2021-11-11",
			      "latest": {"name": "9.6.24", "date": "2021-11-11"}}]},
			  {"name": "windows-server", "label": "Microsoft Windows Server", "category": "os",
			   "identifiers": [],
			   "releases": [
			     {"name": "2025", "releaseDate": "2024-11-01", "eolFrom": "2034-10-10", "latest": null}]}
			]}
			""";

	private final List<SoftwareProduct> products = EndOfLifeCatalog.parse(new JsonMapper().readTree(PRODUCTS));

	@Test
	void readsEveryProductWithItsReleases() {
		assertThat(products).extracting(SoftwareProduct::name).containsExactly("postgresql", "windows-server");
		SoftwareProduct postgresql = products.getFirst();
		assertThat(postgresql.label()).isEqualTo("PostgreSQL");
		assertThat(postgresql.category()).isEqualTo("database");
		assertThat(postgresql.releases()).hasSize(2);
		SoftwareRelease seventeen = postgresql.releases().getFirst();
		assertThat(seventeen.name()).isEqualTo("17");
		assertThat(seventeen.releaseDate()).isEqualTo(LocalDate.of(2024, 9, 26));
		assertThat(seventeen.eolFrom()).isEqualTo(LocalDate.of(2029, 11, 8));
		assertThat(seventeen.latest()).isEqualTo("17.7");
		assertThat(seventeen.latestDate()).isEqualTo(LocalDate.of(2026, 11, 13));
	}

	@Test
	void takesTheCpe23NameOfTheProduct() {
		assertThat(products.getFirst().cpe()).isEqualTo("cpe:2.3:a:postgresql:postgresql");
	}

	@Test
	void anOldStyleCpeIsTurnedIntoA23Name() throws Exception {
		List<SoftwareProduct> solaris = EndOfLifeCatalog.parse(new JsonMapper().readTree("""
				{"result": [{"name": "oracle-solaris", "label": "Oracle Solaris", "category": "os",
				  "identifiers": [{"type": "cpe", "id": "cpe:/o:oracle:solaris"}], "releases": []}]}
				"""));
		assertThat(solaris.getFirst().cpe()).isEqualTo("cpe:2.3:o:oracle:solaris");
	}

	@Test
	void aReleaseOutOfSupportWithoutAnEndDateIsStillMarkedEol() {
		List<SoftwareProduct> android = EndOfLifeCatalog.parse(new JsonMapper().readTree("""
				{"result": [{"name": "android", "label": "Android OS", "category": "os", "identifiers": [],
				  "releases": [
				    {"name": "16", "releaseDate": "2025-06-10", "isEol": false, "eolFrom": null},
				    {"name": "4.3", "releaseDate": "2013-07-24", "isEol": true, "eolFrom": null}]}]}
				"""));
		List<SoftwareRelease> releases = android.getFirst().releases();
		assertThat(releases).extracting(SoftwareRelease::eolFrom).containsOnlyNulls();
		assertThat(releases).extracting(SoftwareRelease::eol).containsExactly(false, true);
	}

	@Test
	void eolIsUnknownWhenTheFileDoesNotSayIt() {
		assertThat(products.getFirst().releases().getFirst().eol()).isNull();
	}

	@Test
	void aProductWithoutCpeOrLatestVersionIsKept() {
		SoftwareProduct windowsServer = products.get(1);
		assertThat(windowsServer.cpe()).isNull();
		assertThat(windowsServer.releases().getFirst().latest()).isNull();
	}

}
