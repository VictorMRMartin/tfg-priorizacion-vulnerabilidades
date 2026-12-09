package es.uclm.tfg.priorizacion.assetbase;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

/** Product names as they are in the NVD CPE dictionary (December 2026). */
class HardwareMatcherTest {

	private final CpeDictionary dictionary = new CpeDictionary();

	private final HardwareMatcher matcher = new HardwareMatcher(dictionary);

	@Test
	void joinsALaptopToItsFirmware() {
		dictionary.add("cpe:2.3:h:lenovo:thinkpad:-:*:*:*:*:*:*:*");
		dictionary.add("cpe:2.3:h:lenovo:thinkpad_t470:-:*:*:*:*:*:*:*");
		dictionary.add("cpe:2.3:o:lenovo:thinkpad_t470_firmware:-:*:*:*:*:*:*:*");

		HardwareMatch match = matcher.match("lenovo", "ThinkPad", "ThinkPad T470 W10DG 20JNS5R100").orElseThrow();

		assertThat(match.key()).isEqualTo("thinkpad_t470");
		assertThat(match.hardwareCpe()).isEqualTo("cpe:2.3:h:lenovo:thinkpad_t470");
		assertThat(match.firmwareCpe()).isEqualTo("cpe:2.3:o:lenovo:thinkpad_t470_firmware");
		assertThat(match.family()).isFalse();
	}

	@Test
	void hpeServersCarryAServerSuffix() {
		dictionary.add("cpe:2.3:h:hpe:proliant_dl380_gen10_server:-:*:*:*:*:*:*:*");
		dictionary.add("cpe:2.3:o:hpe:proliant_dl380_gen10_server_firmware:-:*:*:*:*:*:*:*");

		HardwareMatch match = matcher.match("hpe", "ProLiant", "ProLiant DL380 Gen10").orElseThrow();

		assertThat(match.hardwareCpe()).isEqualTo("cpe:2.3:h:hpe:proliant_dl380_gen10_server");
		assertThat(match.firmwareCpe()).isEqualTo("cpe:2.3:o:hpe:proliant_dl380_gen10_server_firmware");
	}

	@Test
	void aShorterKeyWithFirmwareWinsOverALongerOneWithOnlyHardware() {
		dictionary.add("cpe:2.3:h:hp:elitebook_840_g5_hc:-:*:*:*:*:*:*:*");
		dictionary.add("cpe:2.3:h:hp:elitebook_840_g5:-:*:*:*:*:*:*:*");
		dictionary.add("cpe:2.3:o:hp:elitebook_840_g5_firmware:-:*:*:*:*:*:*:*");

		HardwareMatch match = matcher.match("hp", "EliteBook", "EliteBook 840 G5 HC").orElseThrow();

		assertThat(match.key()).isEqualTo("elitebook_840_g5");
		assertThat(match.firmwareCpe()).isEqualTo("cpe:2.3:o:hp:elitebook_840_g5_firmware");
	}

	@Test
	void keepsTheHardwareWhenThereIsNoFirmware() {
		dictionary.add("cpe:2.3:h:dell:latitude_5440:-:*:*:*:*:*:*:*");

		HardwareMatch match = matcher.match("dell", "Latitude", "Latitude 5440").orElseThrow();

		assertThat(match.hardwareCpe()).isEqualTo("cpe:2.3:h:dell:latitude_5440");
		assertThat(match.firmwareCpe()).isNull();
	}

	@Test
	void otherVendorsAndFamilyNamesDoNotCount() {
		dictionary.add("cpe:2.3:o:dell:latitude_5440_firmware:-:*:*:*:*:*:*:*");

		assertThat(matcher.match("hp", "Latitude", "Latitude 5440")).isEmpty();
		assertThat(matcher.match("dell", "ThinkPad", "ThinkPad Edge")).isEmpty();
	}

	@Test
	void findsTheGenerationAsNvdWritesIt() {
		dictionary.add("cpe:2.3:o:lenovo:thinkpad_x1_carbon_firmware:-:*:*:*:*:*:*:*");
		dictionary.add("cpe:2.3:h:lenovo:thinkpad_x1_carbon_7th_gen:-:*:*:*:*:*:*:*");
		dictionary.add("cpe:2.3:o:lenovo:thinkpad_x1_carbon_7th_gen_firmware:-:*:*:*:*:*:*:*");
		dictionary.add("cpe:2.3:h:lenovo:thinkpad_x1_carbon_gen_9:-:*:*:*:*:*:*:*");
		dictionary.add("cpe:2.3:o:lenovo:thinkpad_x1_carbon_9th_gen_firmware:-:*:*:*:*:*:*:*");

		HardwareMatch seventh = matcher.match("lenovo", "ThinkPad", "ThinkPad X1 Carbon 7th 20QDCTO1WW").orElseThrow();
		HardwareMatch ninth = matcher.match("lenovo", "ThinkPad", "ThinkPad X1 Carbon Gen 9 20XWCTO1WW").orElseThrow();

		assertThat(seventh.firmwareCpe()).isEqualTo("cpe:2.3:o:lenovo:thinkpad_x1_carbon_7th_gen_firmware");
		assertThat(seventh.family()).isFalse();
		assertThat(ninth.firmwareCpe()).isEqualTo("cpe:2.3:o:lenovo:thinkpad_x1_carbon_9th_gen_firmware");
		assertThat(ninth.family()).isFalse();
	}

	@Test
	void whenOnlyTheFamilyIsInNvdTheMatchSaysSo() {
		dictionary.add("cpe:2.3:o:lenovo:thinkpad_x1_carbon_firmware:-:*:*:*:*:*:*:*");

		HardwareMatch match = matcher.match("lenovo", "ThinkPad", "ThinkPad X1 Carbon 3rd 20BS").orElseThrow();

		assertThat(match.key()).isEqualTo("thinkpad_x1_carbon");
		assertThat(match.family()).isTrue();
	}

	@Test
	void theModelWithoutFirmwareGoesBeforeTheFamilyWithFirmware() {
		dictionary.add("cpe:2.3:o:hp:probook_450_firmware:-:*:*:*:*:*:*:*");
		dictionary.add("cpe:2.3:h:hp:probook_450_g5:-:*:*:*:*:*:*:*");

		HardwareMatch match = matcher.match("hp", "ProBook", "ProBook 450 G5").orElseThrow();

		assertThat(match.hardwareCpe()).isEqualTo("cpe:2.3:h:hp:probook_450_g5");
		assertThat(match.firmwareCpe()).isNull();
		assertThat(match.family()).isFalse();
	}

	@Test
	void theFirstGenerationFirmwareMayHaveNoNumberAndKeepsTheModelHardware() {
		dictionary.add("cpe:2.3:h:lenovo:thinkpad_t14s_gen_1:-:*:*:*:*:*:*:*");
		dictionary.add("cpe:2.3:o:lenovo:thinkpad_t14s_firmware:-:*:*:*:*:*:*:*");
		dictionary.add("cpe:2.3:o:lenovo:thinkpad_t14s_gen_2_firmware:-:*:*:*:*:*:*:*");

		HardwareMatch first = matcher.match("lenovo", "ThinkPad", "ThinkPad T14s Gen 1 20UJS00K00").orElseThrow();
		HardwareMatch fourth = matcher.match("lenovo", "ThinkPad", "ThinkPad T14s Gen 4 21F6CTO1WW").orElseThrow();

		assertThat(first.hardwareCpe()).isEqualTo("cpe:2.3:h:lenovo:thinkpad_t14s_gen_1");
		assertThat(first.firmwareCpe()).isEqualTo("cpe:2.3:o:lenovo:thinkpad_t14s_firmware");
		assertThat(first.family()).isFalse();
		assertThat(fourth.firmwareCpe()).isEqualTo("cpe:2.3:o:lenovo:thinkpad_t14s_firmware");
		assertThat(fourth.family()).isTrue();
	}

	@Test
	void findsNamesWithHyphensAndHpNamesWithTheirFormFactor() {
		dictionary.add("cpe:2.3:o:supermicro:x10sll-f_firmware:-:*:*:*:*:*:*:*");
		dictionary.add("cpe:2.3:o:hp:probook_445_14_inch_g9_notebook_pc_firmware:-:*:*:*:*:*:*:*");

		assertThat(matcher.match("supermicro", "X10", "X10SLL-F").orElseThrow().firmwareCpe())
				.isEqualTo("cpe:2.3:o:supermicro:x10sll-f_firmware");
		assertThat(matcher.match("hp", "ProBook", "ProBook 445 14 inch G9 Notebook PC").orElseThrow().firmwareCpe())
				.isEqualTo("cpe:2.3:o:hp:probook_445_14_inch_g9_notebook_pc_firmware");
	}

	@Test
	void aModelCodeIsFoundAtTheEndOfALongerNvdName() {
		dictionary.add("cpe:2.3:o:intel:nuc_10_performance_kit_nuc10i3fnh_firmware:-:*:*:*:*:*:*:*");
		dictionary.add("cpe:2.3:o:intel:nuc_10_performance_kit_nuc10i3fnhf_firmware:-:*:*:*:*:*:*:*");

		HardwareMatch match = matcher.match("intel", "NUC10i3FNH", "NUC10i3FNH").orElseThrow();

		assertThat(match.firmwareCpe()).isEqualTo("cpe:2.3:o:intel:nuc_10_performance_kit_nuc10i3fnh_firmware");
		assertThat(match.family()).isFalse();
	}

}
