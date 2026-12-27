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
