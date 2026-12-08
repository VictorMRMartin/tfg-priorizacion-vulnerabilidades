package es.uclm.tfg.priorizacion.assetbase;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

/** Real model names from linuxhw and the product name NVD uses for them. */
class ModelNamesTest {

	@Test
	void normalizeLowercasesAndJoinsWordsWithUnderscores() {
		assertThat(ModelNames.normalize("Intel(R) NUC Kit NUC8i5BEH")).isEqualTo("intel_nuc_kit_nuc8i5beh");
		assertThat(ModelNames.normalize("ThinkSystem SR650 -[7X06CTO1WW]-")).isEqualTo("thinksystem_sr650_7x06cto1ww");
	}

	@Test
	void normalizeKeepsHyphensAndDotsInsideAWordAsNvdDoes() {
		assertThat(ModelNames.normalize("X10SLL-F")).isEqualTo("x10sll-f");
		assertThat(ModelNames.normalize("ZBook Fury 15.6 inch G8")).isEqualTo("zbook_fury_15.6_inch_g8");
	}

	@Test
	void lenovoMachineTypeCodesAreDroppedFromTheEnd() {
		assertThat(ModelNames.keys("ThinkPad", "ThinkPad T470 W10DG 20JNS5R100").model())
				.startsWith("thinkpad_t470_w10dg_20jns5r100")
				.contains("thinkpad_t470");
	}

	@Test
	void keysGoFromLongestToShortest() {
		assertThat(ModelNames.keys("ThinkSystem", "ThinkSystem SR650 -[7X06CTO1WW]-").model())
				.containsSubsequence("thinksystem_sr650_7x06cto1ww", "thinksystem_sr650");
	}

	@Test
	void theWholeNameIsTriedBeforeRemovingVendorAndFormFactorWords() {
		assertThat(ModelNames.keys("EliteBook", "HP EliteBook 840 G5 Notebook PC").model())
				.startsWith("elitebook_840_g5_notebook_pc", "elitebook_840_g5");
		assertThat(ModelNames.keys("ProDesk", "ProDesk 400 G6 SFF").model()).startsWith("prodesk_400_g6_sff",
				"prodesk_400_g6");
		assertThat(ModelNames.keys("ProBook", "ProBook 445 14 inch G9 Notebook PC").model())
				.startsWith("probook_445_14_inch_g9_notebook_pc");
	}

	@Test
	void theNameIsAlsoTriedWithHyphensAndDotsTurnedIntoUnderscores() {
		assertThat(ModelNames.keys("ZBook", "ZBook Fury 15.6 inch G8").model())
				.containsSubsequence("zbook_fury_15.6_inch_g8", "zbook_fury_15_6_inch_g8");
	}

	@Test
	void theSeriesIsTriedInFrontOfAShortModelName() {
		assertThat(ModelNames.keys("Latitude", "5440").model()).containsExactly("latitude_5440");
		assertThat(ModelNames.keys("ThinkPad", "T14").model()).containsExactly("thinkpad_t14");
	}

	@Test
	void aOneWordKeyNeedsLettersDigitsAndFiveCharacters() {
		assertThat(ModelNames.keys("X10", "X10SLL-F").model()).startsWith("x10sll-f").doesNotContain("x10sll");
		assertThat(ModelNames.keys("NUC10i3FNH", "NUC10i3FNH").model()).containsExactly("nuc10i3fnh");
		assertThat(ModelNames.keys("Q170T", "Q170T").model()).containsExactly("q170t");
		assertThat(ModelNames.keys("T14", "T14").model()).isEmpty();
	}

	@Test
	void aKeyWithoutDigitsNamesAFamilyNotAModel() {
		assertThat(ModelNames.keys("ThinkPad", "ThinkPad T470 W10DG 20JNS5R100").model()).doesNotContain("thinkpad");
		assertThat(ModelNames.keys("ThinkPad", "ThinkPad Edge").model()).isEmpty();
	}

	@Test
	void theGenerationIsAlsoWrittenTheWaysNvdWritesIt() {
		assertThat(ModelNames.keys("ThinkPad", "ThinkPad X1 Carbon 7th 20QDCTO1WW").model())
				.contains("thinkpad_x1_carbon_7th", "thinkpad_x1_carbon_7th_gen", "thinkpad_x1_carbon_gen_7");
		assertThat(ModelNames.keys("ThinkPad", "ThinkPad X1 Carbon Gen 9 20XWCTO1WW").model())
				.contains("thinkpad_x1_carbon_gen_9", "thinkpad_x1_carbon_9th_gen");
	}

	@Test
	void aKeyWithoutTheGenerationIsOnlyTheFamily() {
		ModelKeys keys = ModelNames.keys("ThinkPad", "ThinkPad X1 Carbon 7th 20QDCTO1WW");
		assertThat(keys.model()).doesNotContain("thinkpad_x1_carbon", "thinkpad_x1");
		assertThat(keys.family()).containsExactly("thinkpad_x1_carbon");
		assertThat(ModelNames.keys("ProBook", "ProBook 450 G5").family()).containsExactly("probook_450");
		assertThat(ModelNames.keys("Latitude", "Latitude 5440").family()).isEmpty();
	}

	@Test
	void theFirstGenerationAlsoGoesWithoutItsNumber() {
		ModelKeys keys = ModelNames.keys("ThinkPad", "ThinkPad T14s Gen 1 20UJS00K00");
		assertThat(keys.model()).containsSubsequence("thinkpad_t14s_gen_1", "thinkpad_t14s");
		assertThat(keys.family()).isEmpty();
	}

}
