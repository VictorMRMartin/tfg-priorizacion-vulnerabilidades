package es.uclm.tfg.priorizacion.scenario.generator;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;

import tools.jackson.core.JacksonException;
import tools.jackson.databind.json.JsonMapper;

/** S2-5: the MAGERIT v3 asset type of a function, read from the catalogue as MAGERIT writes it. */
class MageritAssetTypeTest {

	private static final JsonMapper JSON = new JsonMapper();

	@Test
	void aFunctionReadsItsTypeByTheCodeOfMagerit() {
		FunctionCatalog.Function function = JSON.readValue("""
				{ "id": "base-datos", "name": "Base de datos", "mageritType": "SW.std.dbms", "assetType": "servidor",
				  "candidates": [] }""", FunctionCatalog.Function.class);

		assertThat(function.mageritType()).isEqualTo(MageritAssetType.SW_STD_DBMS);
		assertThat(function.mageritType().label()).isEqualTo("sistema de gestión de bases de datos");
		assertThat(JSON.writeValueAsString(function.mageritType())).isEqualTo("\"SW.std.dbms\"");
	}

	/** S3-1: the general type of v4 of each family, and the two of [HW] that v4 puts with the networks. */
	@Test
	void aTypeHasItsGeneralTypeInMagerit4() {
		assertThat(MageritAssetType.SW_STD_DBMS.generalType()).isEqualTo("Aplicaciones informáticas (software)");
		assertThat(MageritAssetType.HW_NETWORK_FIREWALL.generalType()).isEqualTo("Equipos informáticos (hardware)");
		assertThat(MageritAssetType.HW_BP.generalType()).isEqualTo("Redes y comunicaciones");
		assertThat(MageritAssetType.HW_NETWORK.generalType()).isEqualTo("Redes y comunicaciones");
		assertThat(MageritAssetType.S_DIR.generalType()).isEqualTo("Servicios auxiliares");
	}

	/** A code that is not a type of the catalogue stops the catalogue from loading, rather than going unnoticed. */
	@Test
	void anUnknownCodeDoesNotLoad() {
		assertThatThrownBy(() -> JSON.readValue("""
				{ "id": "x", "name": "X", "mageritType": "SW.dbms", "assetType": "servidor", "candidates": [] }""",
				FunctionCatalog.Function.class))
				.isInstanceOf(JacksonException.class)
				.hasMessageContaining("SW.dbms");
	}

}
