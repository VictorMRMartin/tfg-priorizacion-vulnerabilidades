package es.uclm.tfg.priorizacion.sources.kev;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import es.uclm.tfg.priorizacion.vulnerability.KevEntry;
import tools.jackson.databind.json.JsonMapper;

/** Reads a catalog with the same fields as CISA's known_exploited_vulnerabilities.json (Nov 2026). */
class KevReaderTest {

	@TempDir
	Path folder;

	private final KevReader reader = new KevReader(null, new JsonMapper(), null);

	@Test
	void readsEveryEntry() throws IOException {
		Path file = folder.resolve("kev.json");
		Files.writeString(file, """
				{"title": "CISA Catalog of Known Exploited Vulnerabilities", "catalogVersion": "2026.11.24",
				 "count": 2, "vulnerabilities": [
				  {"cveID": "CVE-2024-38475", "vendorProject": "Apache", "product": "HTTP Server",
				   "vulnerabilityName": "Apache HTTP Server Improper Escaping of Output Vulnerability",
				   "dateAdded": "2025-05-01", "shortDescription": "...", "requiredAction": "...",
				   "dueDate": "2025-05-22", "knownRansomwareCampaignUse": "Unknown", "notes": "", "cwes": ["CWE-116"]},
				  {"cveID": "CVE-2026-0002", "vendorProject": "Example", "product": "Thing",
				   "vulnerabilityName": "Example", "dateAdded": "2026-07-03", "knownRansomwareCampaignUse": "Known"}
				]}""");

		List<KevEntry> entries = reader.read(file);

		assertThat(entries).hasSize(2);
		KevEntry apache = entries.getFirst();
		assertThat(apache.getCveId()).isEqualTo("CVE-2024-38475");
		assertThat(apache.getDateAdded()).isEqualTo(LocalDate.of(2025, 5, 1));
		assertThat(apache.getVendorProject()).isEqualTo("Apache");
		assertThat(apache.getDueDate()).isEqualTo(LocalDate.of(2025, 5, 22));
		assertThat(apache.getKnownRansomwareUse()).isEqualTo("Unknown");
		assertThat(entries.get(1).getDueDate()).isNull();
	}

}
